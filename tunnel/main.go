// Command vms-tunnel is the vms client's WireGuard tunnel in user space: wireguard-go with its
// gVisor network stack, so it needs no tun device, no root and no kernel module. It carries one TCP
// connection to an address inside the tunnel on its standard input and output, which is what ssh
// runs as a ProxyCommand.
//
//	vms-tunnel proxy --config FILE --target IP:PORT [--timeout SECONDS]
//	vms-tunnel version
//
// The configuration file is JSON (schema chutes.vms-tunnel.v1) that the client writes after it has
// verified the machine: this side's private key, the machine's public key (read over the attested
// channel), the machine's UDP endpoint, this side's tunnel address and the tunnel's network. The
// file must be a regular file owned by the user running vms-tunnel, with no group or other access.
// The target must be inside the tunnel's network.
//
// Exit status: 0 when the connection ends, 1 when the tunnel or the connection fails, 2 for a usage
// or configuration error.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	schema        = "chutes.vms-tunnel.v1"
	version       = "1"
	maxConfig     = 64 * 1024
	minMTU        = 576
	maxMTU        = 1420
	maxKeepalive  = 3600
	defaultDial   = 20
	maxDial       = 300
	exitFailure   = 1
	exitUsage     = 2
	keyLength     = 32
	wireguardPath = "golang.zx2c4.com/wireguard"
)

// Config is the tunnel file the client writes.
type Config struct {
	Schema              string `json:"schema"`
	PrivateKey          string `json:"private_key"`
	PeerPublicKey       string `json:"peer_public_key"`
	Endpoint            string `json:"endpoint"`
	Address             string `json:"address"`
	AllowedIPs          string `json:"allowed_ips"`
	MTU                 int    `json:"mtu"`
	PersistentKeepalive int    `json:"persistent_keepalive"`
}

// tunnel is a checked configuration.
type tunnel struct {
	privateKey []byte
	peerKey    []byte
	endpoint   string
	address    netip.Addr
	network    netip.Prefix
	mtu        int
	keepalive  int
}

type usageError struct{ text string }

func (e usageError) Error() string { return e.text }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

func decodeKey(name, value string) ([]byte, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(raw) != keyLength || base64.StdEncoding.EncodeToString(raw) != value {
		return nil, usagef("%s is not a WireGuard key (base64 of 32 bytes)", name)
	}
	return raw, nil
}

// readConfig reads the file at path: a regular file (not a symbolic link) owned by this user, with
// no group or other access, at most 64 KiB.
func readConfig(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, usagef("cannot open the tunnel file: %v", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, usagef("cannot read the tunnel file: %v", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || int(stat.Uid) != os.Getuid() || info.Mode().Perm()&0o077 != 0 {
		return nil, usagef("the tunnel file must be a regular file you own, with mode 0600")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfig+1))
	if err != nil {
		return nil, usagef("cannot read the tunnel file: %v", err)
	}
	if len(data) > maxConfig {
		return nil, usagef("the tunnel file is larger than 64 KiB")
	}
	return data, nil
}

func parseConfig(data []byte) (*tunnel, error) {
	var config Config
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return nil, usagef("the tunnel file is not valid: %v", err)
	}
	if decoder.More() {
		return nil, usagef("the tunnel file holds more than one JSON value")
	}
	if config.Schema != schema {
		return nil, usagef("the tunnel file is not %s", schema)
	}
	privateKey, err := decodeKey("private_key", config.PrivateKey)
	if err != nil {
		return nil, err
	}
	peerKey, err := decodeKey("peer_public_key", config.PeerPublicKey)
	if err != nil {
		return nil, err
	}
	network, err := netip.ParsePrefix(config.AllowedIPs)
	if err != nil || !network.Addr().Is4() || network.Masked() != network {
		return nil, usagef("allowed_ips is not an IPv4 network in CIDR form")
	}
	address, err := netip.ParseAddr(config.Address)
	if err != nil || !address.Is4() || !network.Contains(address) {
		return nil, usagef("address is not an IPv4 address inside allowed_ips")
	}
	host, port, err := net.SplitHostPort(config.Endpoint)
	if err != nil || host == "" || port == "" {
		return nil, usagef("endpoint is not HOST:PORT")
	}
	if config.MTU < minMTU || config.MTU > maxMTU {
		return nil, usagef("mtu is not between %d and %d", minMTU, maxMTU)
	}
	if config.PersistentKeepalive < 0 || config.PersistentKeepalive > maxKeepalive {
		return nil, usagef("persistent_keepalive is not between 0 and %d", maxKeepalive)
	}
	return &tunnel{
		privateKey: privateKey,
		peerKey:    peerKey,
		endpoint:   config.Endpoint,
		address:    address,
		network:    network,
		mtu:        config.MTU,
		keepalive:  config.PersistentKeepalive,
	}, nil
}

func parseTarget(value string, network netip.Prefix) (netip.AddrPort, error) {
	target, err := netip.ParseAddrPort(value)
	if err != nil || target.Port() == 0 || !target.Addr().Is4() {
		return netip.AddrPort{}, usagef("--target is not IPV4:PORT")
	}
	if !network.Contains(target.Addr()) {
		return netip.AddrPort{}, usagef("--target %s is not inside the tunnel's network %s", target.Addr(), network)
	}
	return target, nil
}

// start brings the tunnel up: the netstack interface with this side's address, and the device
// with its one peer. The endpoint's host name, if any, is resolved here.
func start(t *tunnel) (*device.Device, *netstack.Net, error) {
	endpoint, err := net.ResolveUDPAddr("udp", t.endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot resolve the endpoint %s: %v", t.endpoint, err)
	}
	// The resolver returns an IPv4 address in its IPv4-mapped IPv6 form, which the device would
	// send on its IPv6 socket.
	address := endpoint.AddrPort()
	address = netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	tunDevice, tnet, err := netstack.CreateNetTUN([]netip.Addr{t.address}, nil, t.mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create the user-space network: %v", err)
	}
	logger := &device.Logger{
		Verbosef: device.DiscardLogf,
		Errorf:   device.DiscardLogf,
	}
	dev := device.NewDevice(tunDevice, conn.NewDefaultBind(), logger)
	settings := fmt.Sprintf(
		"private_key=%s\npublic_key=%s\nendpoint=%s\nallowed_ip=%s\npersistent_keepalive_interval=%d\n",
		hex.EncodeToString(t.privateKey),
		hex.EncodeToString(t.peerKey),
		address.String(),
		t.network.String(),
		t.keepalive,
	)
	if err := dev.IpcSet(settings); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("cannot configure the tunnel: %v", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("cannot start the tunnel: %v", err)
	}
	return dev, tnet, nil
}

// closeWriter is a connection that can end its sending side alone.
type closeWriter interface {
	CloseWrite() error
}

// splice copies in to the connection and the connection to out until the far side closes: the end
// of in closes only the sending side, so the far side's answer still arrives.
func splice(connection net.Conn, in io.Reader, out io.Writer) error {
	var once sync.Once
	done := make(chan error, 2)
	go func() {
		_, err := io.Copy(connection, in)
		if half, ok := connection.(closeWriter); ok {
			half.CloseWrite()
		} else {
			once.Do(func() { connection.Close() })
		}
		if err != nil {
			done <- err
		}
	}()
	go func() {
		_, err := io.Copy(out, connection)
		done <- err
	}()
	err := <-done
	once.Do(func() { connection.Close() })
	return err
}

func proxy(args []string, in io.Reader, out io.Writer, stderr io.Writer) int {
	flags := flag.NewFlagSet("proxy", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "the tunnel file")
	targetText := flags.String("target", "", "IPV4:PORT inside the tunnel")
	timeout := flags.Int("timeout", defaultDial, "seconds to wait for the connection")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *configPath == "" || *targetText == "" || flags.NArg() != 0 {
		fmt.Fprintln(stderr, "vms-tunnel: usage: vms-tunnel proxy --config FILE --target IP:PORT [--timeout SECONDS]")
		return exitUsage
	}
	if *timeout < 1 || *timeout > maxDial {
		fmt.Fprintf(stderr, "vms-tunnel: --timeout is 1 to %d seconds\n", maxDial)
		return exitUsage
	}
	data, err := readConfig(*configPath)
	if err != nil {
		fmt.Fprintf(stderr, "vms-tunnel: %v\n", err)
		return exitUsage
	}
	t, err := parseConfig(data)
	if err != nil {
		fmt.Fprintf(stderr, "vms-tunnel: %v\n", err)
		return exitUsage
	}
	target, err := parseTarget(*targetText, t.network)
	if err != nil {
		fmt.Fprintf(stderr, "vms-tunnel: %v\n", err)
		return exitUsage
	}
	dev, tnet, err := start(t)
	if err != nil {
		fmt.Fprintf(stderr, "vms-tunnel: %v\n", err)
		return exitFailure
	}
	defer dev.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	connection, err := tnet.DialContextTCPAddrPort(ctx, target)
	cancel()
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			fmt.Fprintf(stderr, "vms-tunnel: no answer from %s through the tunnel within %d s\n", target, *timeout)
		} else {
			fmt.Fprintf(stderr, "vms-tunnel: cannot connect to %s through the tunnel: %v\n", target, err)
		}
		return exitFailure
	}
	if err := splice(connection, in, out); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
		fmt.Fprintf(stderr, "vms-tunnel: the connection to %s ended: %v\n", target, err)
		return exitFailure
	}
	return 0
}

func versionText() string {
	wireguard := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, module := range info.Deps {
			if module.Path == wireguardPath {
				wireguard = module.Version
			}
		}
	}
	return fmt.Sprintf("vms-tunnel %s (%s %s, %s %s/%s)", version, wireguardPath, wireguard, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func run(args []string, in io.Reader, out io.Writer, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "vms-tunnel: usage: vms-tunnel proxy --config FILE --target IP:PORT | vms-tunnel version")
		return exitUsage
	}
	switch args[0] {
	case "proxy":
		return proxy(args[1:], in, out, stderr)
	case "version", "--version":
		fmt.Fprintln(out, versionText())
		return 0
	default:
		fmt.Fprintf(stderr, "vms-tunnel: unknown command %q\n", args[0])
		return exitUsage
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
