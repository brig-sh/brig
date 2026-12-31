package wrap

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	pathpkg "path"
	"slices"
)

// GuestMCPConfigPath is the guest's MCP configuration: one file that every
// service this run serves over MCP adds its server to, so the agent is
// handed one path whatever the services are.
const GuestMCPConfigPath = "/brig/mcp/mcp.json"

// MCPEntry is one MCP server in the guest's configuration. TokenVar names
// the guest variable that holds its token: the agent expands it from its
// environment when it reads the file, so the file holds no secret and is the
// same on every exec.
type MCPEntry struct {
	Name, URL, TokenVar string
}

// addMCPEntry adds e to the guest's MCP configuration. A second entry under
// one name is refused rather than left to replace the first.
func (c *Config) addMCPEntry(e MCPEntry) error {
	if slices.ContainsFunc(c.mcpEntries, func(o MCPEntry) bool { return o.Name == e.Name }) {
		return fmt.Errorf("two MCP servers are named %s", e.Name)
	}
	c.mcpEntries = append(c.mcpEntries, e)
	return nil
}

// mcpConfig is the JSON of the guest's MCP configuration.
func (c *Config) mcpConfig() (string, error) {
	type server struct {
		Type    string            `json:"type"`
		URL     string            `json:"url"`
		Headers map[string]string `json:"headers"`
	}
	servers := map[string]server{}
	for _, e := range c.mcpEntries {
		servers[e.Name] = server{
			Type:    "http",
			URL:     e.URL,
			Headers: map[string]string{"Authorization": "Bearer ${" + e.TokenVar + "}"},
		}
	}
	b, err := json.Marshal(struct {
		MCPServers map[string]server `json:"mcpServers"`
	}{servers})
	return string(b), err
}

// deliverMCPConfig writes the guest's MCP configuration to
// GuestMCPConfigPath, for a run with an entry, the way deliverBrigCA writes
// the CA: root's and 0644 in a directory of root's, outside the guest home,
// on stdin, on every exec. The agent reads it and cannot change it, so it
// cannot point itself at another server with a token.
//
// Another exec may start the agent while this one writes, so the file is
// written under a name of this exec's own beside it and renamed into place.
// Written in place, the agent could read it missing, empty or in part, and
// two execs creating it at once would fail one of them.
func (c *Config) deliverMCPConfig() error {
	if c.MCPConfig() == "" {
		return nil
	}
	body, err := c.mcpConfig()
	if err != nil {
		return err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := GuestMCPConfigPath + "." + hex.EncodeToString(suffix) + ".new"
	dir := pathpkg.Dir(GuestMCPConfigPath)
	if err := c.guestRoot("sh", "-c", guestFileCreateScript, "sh", dir, tmp); err != nil {
		return fmt.Errorf("could not create %s in the sandbox: %w", GuestMCPConfigPath, err)
	}
	if err := c.feedGuestFile(tmp, body); err != nil {
		_ = c.guestRoot("sh", "-c", guestFileDropScript, "sh", tmp)
		return err
	}
	if err := c.guestRoot("sh", "-c", guestFileReplaceScript, "sh", tmp, GuestMCPConfigPath); err != nil {
		_ = c.guestRoot("sh", "-c", guestFileDropScript, "sh", tmp)
		return fmt.Errorf("could not write %s in the sandbox: %w", GuestMCPConfigPath, err)
	}
	return nil
}

// MCPConfig is the guest path of this run's MCP configuration, or "" when no
// service added an entry to it.
//
// A run with a server that is declared and unserved has the path too, and
// its file then lists the servers that are served, or none. The path is an
// argument of the agent, which the approval of a target covers, so it must
// not come and go with what a deployment answers.
func (c *Config) MCPConfig() string {
	if len(c.mcpEntries) == 0 && len(c.mcpUnserved) == 0 {
		return ""
	}
	return GuestMCPConfigPath
}
