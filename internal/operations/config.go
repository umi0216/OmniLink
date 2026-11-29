package operations

type Config struct {
	Enabled   bool   `json:"enabled"`
	Directory string `json:"directory,omitempty"`
}
