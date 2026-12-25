package sandbox

// Config describes the kernel sandbox policy applied right before exec'ing
// the wrapped package manager.
type Config struct {
	ReadOnlyPaths     []string `json:"ro_paths"`
	ReadWritePaths    []string `json:"rw_paths"`
	EnforceTCP        bool     `json:"enforce_tcp"`
	AllowConnectPorts []uint16 `json:"allow_connect_ports"`
	AllowListenPorts  []uint16 `json:"allow_listen_ports"`
	BlockUDP          bool     `json:"block_udp"`
}

// Status reports the active OS sandbox backend and its enforcement capabilities.
type Status struct {
	Backend     string
	Supported   bool
	EnforcesFS  bool
	EnforcesTCP bool
	EnforcesUDP bool
	Detail      string
}
