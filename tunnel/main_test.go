package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func keyPair(t *testing.T) (private, public []byte) {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key.Bytes(), key.PublicKey().Bytes()
}

func b64(raw []byte) string { return base64.StdEncoding.EncodeToString(raw) }

// server is the machine's side: a netstack device whose one peer is the client, with an
// uppercasing echo on serverAddress:port.
func server(t *testing.T, private, clientPublic []byte, clientAddress string, port uint16) (*device.Device, int) {
	t.Helper()
	tunDevice, tnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("10.99.0.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dev := device.NewDevice(tunDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	settings := fmt.Sprintf("private_key=%s\nlisten_port=0\npublic_key=%s\nallowed_ip=%s/32\n",
		hex.EncodeToString(private), hex.EncodeToString(clientPublic), clientAddress)
	if err := dev.IpcSet(settings); err != nil {
		t.Fatal(err)
	}
	if err := dev.Up(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dev.Close)
	state, err := dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	listen := 0
	for _, line := range strings.Split(state, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			fmt.Sscanf(value, "%d", &listen)
		}
	}
	if listen == 0 {
		t.Fatal("the server device has no listen port")
	}
	listener, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(netip.MustParseAddr("10.99.0.1"), port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				data, _ := io.ReadAll(connection)
				connection.Write(bytes.ToUpper(data))
			}()
		}
	}()
	return dev, listen
}

func writeConfig(t *testing.T, config Config, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tunnel.json")
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func clientConfig(clientPrivate, serverPublic []byte, listen int) Config {
	return Config{
		Schema:              schema,
		PrivateKey:          b64(clientPrivate),
		PeerPublicKey:       b64(serverPublic),
		Endpoint:            fmt.Sprintf("127.0.0.1:%d", listen),
		Address:             "10.99.0.7",
		AllowedIPs:          "10.99.0.0/24",
		MTU:                 1280,
		PersistentKeepalive: 25,
	}
}

func TestProxyCarriesOneConnection(t *testing.T) {
	serverPrivate, serverPublic := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	_, listen := server(t, serverPrivate, clientPublic, "10.99.0.7", 2202)
	path := writeConfig(t, clientConfig(clientPrivate, serverPublic, listen), 0o600)
	var out, errs bytes.Buffer
	code := run([]string{"proxy", "--config", path, "--target", "10.99.0.1:2202", "--timeout", "15"},
		strings.NewReader("hello through the tunnel"), &out, &errs)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if out.String() != "HELLO THROUGH THE TUNNEL" {
		t.Fatalf("got %q", out.String())
	}
}

func TestProxyRefusesAnotherMachineKey(t *testing.T) {
	serverPrivate, _ := keyPair(t)
	clientPrivate, clientPublic := keyPair(t)
	_, otherPublic := keyPair(t)
	_, listen := server(t, serverPrivate, clientPublic, "10.99.0.7", 2202)
	// The client expects another key than the server's: the handshake never completes.
	path := writeConfig(t, clientConfig(clientPrivate, otherPublic, listen), 0o600)
	var out, errs bytes.Buffer
	code := run([]string{"proxy", "--config", path, "--target", "10.99.0.1:2202", "--timeout", "2"},
		strings.NewReader("hello"), &out, &errs)
	if code != exitFailure || out.Len() != 0 || !strings.Contains(errs.String(), "no answer") {
		t.Fatalf("exit %d, out %q, err %q", code, out.String(), errs.String())
	}
}

func TestConfigRefusals(t *testing.T) {
	private, public := keyPair(t)
	good := clientConfig(private, public, 51820)
	cases := map[string]func(*Config){
		"schema":      func(c *Config) { c.Schema = "other" },
		"private key": func(c *Config) { c.PrivateKey = "AAAA" },
		"peer key":    func(c *Config) { c.PeerPublicKey = b64(public) + "=" },
		"network":     func(c *Config) { c.AllowedIPs = "10.99.0.1/24" },
		"address":     func(c *Config) { c.Address = "10.98.0.7" },
		"ipv6":        func(c *Config) { c.Address = "fd00::7" },
		"endpoint":    func(c *Config) { c.Endpoint = "127.0.0.1" },
		"mtu":         func(c *Config) { c.MTU = 9000 },
		"keepalive":   func(c *Config) { c.PersistentKeepalive = -1 },
	}
	for name, change := range cases {
		config := good
		change(&config)
		path := writeConfig(t, config, 0o600)
		var out, errs bytes.Buffer
		code := run([]string{"proxy", "--config", path, "--target", "10.99.0.1:2202"}, strings.NewReader(""), &out, &errs)
		if code != exitUsage {
			t.Errorf("%s: exit %d (%s)", name, code, errs.String())
		}
	}
}

func TestFileAndTargetRefusals(t *testing.T) {
	private, public := keyPair(t)
	good := clientConfig(private, public, 51820)
	open := writeConfig(t, good, 0o644)
	strict := writeConfig(t, good, 0o600)
	link := filepath.Join(t.TempDir(), "link.json")
	if err := os.Symlink(strict, link); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(t.TempDir(), "extra.json")
	if err := os.WriteFile(extra, []byte(`{"schema":"chutes.vms-tunnel.v1","other":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"group-readable file": {"--config", open, "--target", "10.99.0.1:2202"},
		"symbolic link":       {"--config", link, "--target", "10.99.0.1:2202"},
		"unknown field":       {"--config", extra, "--target", "10.99.0.1:2202"},
		"target outside":      {"--config", strict, "--target", "192.168.1.1:22"},
		"target port":         {"--config", strict, "--target", "10.99.0.1:0"},
		"no target":           {"--config", strict},
		"timeout":             {"--config", strict, "--target", "10.99.0.1:2202", "--timeout", "0"},
	}
	for name, args := range cases {
		var out, errs bytes.Buffer
		code := run(append([]string{"proxy"}, args...), strings.NewReader(""), &out, &errs)
		if code != exitUsage {
			t.Errorf("%s: exit %d (%s)", name, code, errs.String())
		}
	}
}

func TestVersion(t *testing.T) {
	var out, errs bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errs); code != 0 || !strings.HasPrefix(out.String(), "vms-tunnel 1 (") {
		t.Fatalf("exit %d: %q", code, out.String())
	}
	if code := run([]string{"other"}, nil, &out, &errs); code != exitUsage {
		t.Fatalf("an unknown command exits %d", code)
	}
}
