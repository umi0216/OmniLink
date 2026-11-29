"""Preserve historical CLI paths and Python imports without copying logic."""
import importlib
import runpy
import sys

def forward(namespace, target):
    name=namespace['__name__']
    if name=='__main__':
        runpy.run_module(target,run_name='__main__')
    else:
        module=importlib.import_module(target)
        namespace.update({k:v for k,v in vars(module).items() if not k.startswith('__')})
        sys.modules[name]=module
