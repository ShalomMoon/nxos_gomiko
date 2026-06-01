package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

type Inventory struct {
	Username       string   `yaml:"username"`
	Password       string   `yaml:"password"`
	TimeoutSeconds int      `yaml:"timeout_seconds"`
	Workers        int      `yaml:"workers"`
	Commands       []string `yaml:"commands"`
	Devices        []Device `yaml:"devices"`
}

type Device struct {
	Name string `yaml:"name"`
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
}

type Result struct {
	Device    string          `json:"device"`
	Host      string          `json:"host"`
	Success   bool            `json:"success"`
	Error     string          `json:"error,omitempty"`
	Commands  []CommandResult `json:"commands,omitempty"`
	Timestamp string          `json:"timestamp"`
}

type CommandResult struct {
	Command string `json:"command"`
	Output  string `json:"output"`
}

type NXOSClient struct {
	device  Device
	config  *ssh.ClientConfig
	timeout time.Duration

	client  *ssh.Client
	session *ssh.Session
	stdin   io.WriteCloser
	output  *bytes.Buffer
}

var promptRegex = regexp.MustCompile(`(?m)[\r\n]?[\w.\-/:()]+[>#]\s*$`)

func main() {
	inv, err := loadInventory("devices.yaml")
	if err != nil {
		log.Fatalf("failed to load inventory: %v", err)
	}

	if inv.Workers <= 0 {
		inv.Workers = 5
	}

	if inv.TimeoutSeconds <= 0 {
		inv.TimeoutSeconds = 15
	}

	jobs := make(chan Device)
	results := make(chan Result)

	var wg sync.WaitGroup

	for i := 0; i < inv.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dev := range jobs {
				results <- collectDevice(inv, dev)
			}
		}()
	}

	go func() {
		for _, dev := range inv.Devices {
			jobs <- dev
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()

	var all []Result
	for r := range results {
		all = append(all, r)
	}

	out, err := json.MarshalIndent(all, "", "  ")
	if err != nil {
		log.Fatalf("failed to marshal results: %v", err)
	}

	fmt.Println(string(out))
}

func loadInventory(path string) (*Inventory, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	var inv Inventory
	if err := yaml.Unmarshal(data, &inv); err != nil {
		return nil, err
	}

	return &inv, nil
}

func collectDevice(inv *Inventory, dev Device) Result {
	result := Result{
		Device:    dev.Name,
		Host:      dev.Host,
		Timestamp: time.Now().Format(time.RFC3339),
	}

	if len(inv.Commands) == 0 {
		result.Error = "no commands configured in inventory"
		return result
	}

	client := NewNXOSClient(dev, inv.Username, inv.Password, time.Duration(inv.TimeoutSeconds)*time.Second)

	if err := client.Connect(); err != nil {
		result.Error = err.Error()
		return result
	}
	defer client.Close()

	if err := client.DisablePaging(); err != nil {
		result.Error = err.Error()
		return result
	}

	for _, cmd := range inv.Commands {
		output, err := client.RunCommand(cmd)
		if err != nil {
			result.Error = err.Error()
			return result
		}

		result.Commands = append(result.Commands, CommandResult{
			Command: cmd,
			Output:  output,
		})
	}

	result.Success = true

	return result
}

func NewNXOSClient(dev Device, username, password string, timeout time.Duration) *NXOSClient {
	if dev.Port == 0 {
		dev.Port = 22
	}

	return &NXOSClient{
		device:  dev,
		timeout: timeout,
		config: &ssh.ClientConfig{
			User: username,
			Auth: []ssh.AuthMethod{
				ssh.Password(password),
			},
			Timeout: timeout,

			// Production note:
			// Replace this with knownhosts.New(...) for strict host key validation.
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		},
		output: &bytes.Buffer{},
	}
}

func (c *NXOSClient) Connect() error {
	addr := net.JoinHostPort(c.device.Host, fmt.Sprintf("%d", c.device.Port))

	client, err := ssh.Dial("tcp", addr, c.config)
	if err != nil {
		return fmt.Errorf("ssh dial failed: %w", err)
	}

	session, err := client.NewSession()
	if err != nil {
		client.Close()
		return fmt.Errorf("session creation failed: %w", err)
	}

	stdin, err := session.StdinPipe()
	if err != nil {
		session.Close()
		client.Close()
		return fmt.Errorf("stdin pipe failed: %w", err)
	}

	session.Stdout = c.output
	session.Stderr = c.output

	modes := ssh.TerminalModes{
		ssh.ECHO:          0,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}

	if err := session.RequestPty("vt100", 80, 40, modes); err != nil {
		session.Close()
		client.Close()
		return fmt.Errorf("pty request failed: %w", err)
	}

	if err := session.Shell(); err != nil {
		session.Close()
		client.Close()
		return fmt.Errorf("shell start failed: %w", err)
	}

	c.client = client
	c.session = session
	c.stdin = stdin

	_, err = c.readUntilPrompt()
	if err != nil {
		return fmt.Errorf("login prompt detection failed: %w", err)
	}

	return nil
}

func (c *NXOSClient) DisablePaging() error {
	_, err := c.RunCommand("terminal length 0")
	return err
}

func (c *NXOSClient) RunCommand(cmd string) (string, error) {
	c.output.Reset()

	if _, err := fmt.Fprintf(c.stdin, "%s\n", cmd); err != nil {
		return "", fmt.Errorf("failed sending command %q: %w", cmd, err)
	}

	raw, err := c.readUntilPrompt()
	if err != nil {
		return "", fmt.Errorf("command %q failed: %w", cmd, err)
	}

	clean := cleanCommandOutput(raw, cmd)
	return clean, nil
}

func (c *NXOSClient) readUntilPrompt() (string, error) {
	deadline := time.Now().Add(c.timeout)

	for {
		if time.Now().After(deadline) {
			return c.output.String(), errors.New("timeout waiting for device prompt")
		}

		out := c.output.String()

		if promptRegex.MatchString(out) {
			return out, nil
		}

		time.Sleep(100 * time.Millisecond)
	}
}

func cleanCommandOutput(raw, cmd string) string {
	lines := strings.Split(raw, "\n")
	var cleaned []string

	for _, line := range lines {
		line = strings.TrimRight(line, "\r")

		if strings.TrimSpace(line) == cmd {
			continue
		}

		if promptRegex.MatchString(line) {
			continue
		}

		cleaned = append(cleaned, line)
	}

	return strings.TrimSpace(strings.Join(cleaned, "\n"))
}

func (c *NXOSClient) Close() {
	if c.stdin != nil {
		_, _ = fmt.Fprintln(c.stdin, "exit")
		_ = c.stdin.Close()
	}

	if c.session != nil {
		_ = c.session.Close()
	}

	if c.client != nil {
		_ = c.client.Close()
	}
}
