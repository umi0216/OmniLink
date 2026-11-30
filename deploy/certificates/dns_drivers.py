#!/usr/bin/python3
"""Unprivileged, versioned TXT driver bridge. Never installs certificates.

Lexicon owns vendor implementations. OmniLink owns only the driver contract;
unknown APIs can implement the same HTTPS contract without an application update.
"""
import argparse
import contextlib
import ctypes
import resource
import socket
import urllib.error
import hashlib
import io
import json
import logging
import os
import re
import sys
import urllib.parse
import urllib.request

VERSION = 1
CAPABILITIES = ['check', 'present', 'cleanup', 'idempotent', 'exact_txt']
MAX_MESSAGE = 65536


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise RuntimeError('dns_redirect_refused')


def catalog():
    rows = [{'id': 'webhook', 'name': 'HTTPS · DNS API v1', 'available': True,
             'fields': [{'name': 'endpoint', 'required': True}, {'name': 'token', 'required': True}],
             'auto_renew': True}]
    try:
        from lexicon._private.discovery import find_providers, find_missing_extras, load_provider_module
    except ImportError:
        return {'version': VERSION, 'drivers': rows, 'runtime': 'webhook-only'}
    for name in find_providers():
        # Local zone files are not a remote DNS API. Never expose file mutation
        # through the DNS credential form.
        if name == 'localzone':
            continue
        parser = argparse.ArgumentParser(add_help=False)
        try:
            load_provider_module(name).Provider.configure_parser(parser)
            fields = [{'name': a.dest, 'required': a.required, 'help': a.help or '',
                       'type': 'boolean' if isinstance(a, (argparse._StoreTrueAction, argparse._StoreFalseAction)) else 'number' if a.type is int else 'string'}
                      for a in parser._actions if a.option_strings]
            available = not find_missing_extras(name)
        except Exception:
            fields, available = [], False
        rows.append({'id': 'lexicon:' + name, 'name': name, 'available': available,
                     'fields': fields, 'auto_renew': available})
    return {'version': VERSION, 'drivers': rows, 'runtime': 'lexicon'}


def validate_config(config):
    if not isinstance(config, dict) or set(config) - {'provider', 'zone', 'credentials'}:
        raise ValueError('dns_invalid_configuration')
    provider, zone, values = config.get('provider'), config.get('zone'), config.get('credentials')
    if not isinstance(provider, str) or not isinstance(zone, str) or not re.fullmatch(r'[a-z0-9.-]{1,253}', zone):
        raise ValueError('dns_invalid_configuration')
    if not isinstance(values, dict) or len(values) > 64:
        raise ValueError('dns_invalid_credentials')
    driver = next((v for v in catalog()['drivers'] if v['id'] == provider and v['available']), None)
    if not driver:
        raise ValueError('dns_driver_unavailable')
    fields = {v['name'] for v in driver['fields']}
    if set(values) - fields or any(not isinstance(v, (str, bool, int)) or len(str(v)) > 16384 for v in values.values()):
        raise ValueError('dns_unknown_credentials')
    for field in driver['fields']:
        if field['required'] and not values.get(field['name']):
            raise ValueError('dns_missing_credentials')
    return driver


def request_key(zone, name, value):
    return hashlib.sha256(('omnilink-dns-v1\0' + zone + '\0' + name + '\0' + value).encode()).hexdigest()


def webhook(config, operation, name, value, receipt):
    credentials = config['credentials']
    url = urllib.parse.urlsplit(credentials['endpoint'])
    if url.scheme != 'https' or not url.hostname or url.username or url.password or url.fragment or url.query:
        raise ValueError('dns_https_endpoint_required')
    token = credentials['token']
    if not isinstance(token, str) or not token or '\n' in token or '\r' in token:
        raise ValueError('dns_invalid_token')
    body = {'version': VERSION, 'operation': operation, 'zone': config['zone'],
            'name': name, 'type': 'TXT', 'value': value, 'ttl': 60,
            'idempotency_key': request_key(config['zone'], name, value), 'receipt': receipt}
    request = urllib.request.Request(credentials['endpoint'], data=json.dumps(body).encode(),
                                    headers={'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(request, timeout=20) as response:
        raw = response.read(MAX_MESSAGE + 1)
    if len(raw) > MAX_MESSAGE:
        raise ValueError('dns_response_too_large')
    result = json.loads(raw)
    if result.get('version') != VERSION or result.get('ok') is not True:
        raise ValueError('dns_driver_failed')
    if operation == 'check' and not set(CAPABILITIES).issubset(result.get('capabilities', [])):
        raise ValueError('dns_driver_capability_mismatch')
    if operation == 'present' and not isinstance(result.get('receipt'), str):
        raise ValueError('dns_receipt_required')
    return {'receipt': result.get('receipt', '')}


def lexicon(config, operation, name, value, receipt):
    from lexicon._private.discovery import load_provider_module
    from lexicon.config import ConfigResolver
    provider = config['provider'].split(':', 1)[1]
    # Exact configured zone: no suffix guessing, ambient environment, config
    # files, credentials in argv or automatic cloud-instance authentication.
    settings = ConfigResolver().with_dict({'provider_name': provider, 'domain': config['zone'],
                                          'ttl': 600, provider: config['credentials']})
    driver = load_provider_module(provider).Provider(settings)
    try:
        driver.authenticate()
        if operation == 'check':
            driver.list_records('TXT')
            return {}
        # Refilter even if an API ignored its name/content query. Never delete
        # an entire RRset; a sibling ACME challenge may be using the same name.
        records = driver.list_records('TXT', name, value)
        exact = [r for r in records if str(r.get('type', '')).upper() == 'TXT'
                 and str(r.get('name', '')).rstrip('.') == name and r.get('content') == value]
        if operation == 'present':
            if not exact and driver.create_record('TXT', name, value) is False:
                raise RuntimeError('dns_present_failed')
            return {'receipt': request_key(config['zone'], name, value)}
        if receipt and receipt != request_key(config['zone'], name, value):
            raise ValueError('dns_receipt_mismatch')
        for record in exact:
            if driver.delete_record(record.get('id'), 'TXT', name, value) is False:
                raise RuntimeError('dns_cleanup_failed')
        return {}
    finally:
        driver.cleanup()


def execute(message):
    if message.get('version') != VERSION:
        raise ValueError('dns_version_mismatch')
    operation = message.get('operation')
    if operation == 'catalog':
        return catalog()
    if operation not in ('check', 'present', 'cleanup'):
        raise ValueError('dns_invalid_operation')
    config = message.get('config')
    validate_config(config)
    name, value, receipt = message.get('name', ''), message.get('value', ''), message.get('receipt', '')
    if operation != 'check':
        if not isinstance(name, str) or not name.startswith('_acme-challenge.') or not (name.endswith('.' + config['zone'])):
            raise ValueError('dns_zone_mismatch')
        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]{20,256}', value):
            raise ValueError('dns_invalid_txt')
    result = (webhook if config['provider'] == 'webhook' else lexicon)(config, operation, name, value, receipt)
    return {'version': VERSION, 'ok': True, **result}


def secure_worker():
    if os.geteuid() == 0:
        raise RuntimeError("dns_unprivileged_worker_required")
    # The worker is already an unprivileged UID. Neither drivers nor descendants
    # may gain privilege through setuid executables; accidental runaway work is bounded.
    if sys.platform == 'linux' and ctypes.CDLL(None).prctl(38, 1, 0, 0, 0) != 0:
        raise RuntimeError('dns_sandbox_failed')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))


def main():
    raw = sys.stdin.buffer.read(MAX_MESSAGE + 1)
    if len(raw) > MAX_MESSAGE:
        raise ValueError('dns_request_too_large')
    logging.disable(logging.CRITICAL)
    # Third-party drivers must not echo secrets or HTTP bodies into our API.
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        result = execute(json.loads(raw))
    print(json.dumps(result))


if __name__ == '__main__':
    try:
        secure_worker()
        main()
    except Exception as error:
        code = 'dns_driver_failed'
        if isinstance(error, (TimeoutError, socket.timeout)): code = 'dns_timeout'
        elif isinstance(error, urllib.error.HTTPError) and error.code in (401, 403): code = 'dns_auth_denied'
        elif isinstance(error, ValueError) and re.fullmatch(r'dns_[a-z_]{1,64}', str(error)): code = str(error)
        print(json.dumps({'version': VERSION, 'ok': False, 'error': code}))
        sys.exit(1)
