package main

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/pbkdf2"
)

const (
	authFile    = ".hytale-auth.json"
	startupFile = "startup.json"

	oauthDeviceAuthURL = "https://oauth.accounts.hytale.com/oauth2/device/auth"
	oauthTokenURL      = "https://oauth.accounts.hytale.com/oauth2/token"
	profilesURL        = "https://account-data.hytale.com/my-account/get-profiles"
	sessionURL         = "https://sessions.hytale.com/game-session/new"

	clientID = "hytale-server"
)

type AuthData struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token"`
	ExpiresAt    time.Time `json:"expires_at"`
	ProfileUUID  string    `json:"profile_uuid,omitempty"`
	Username     string    `json:"username,omitempty"`
}

type DeviceAuthResponse struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Error        string `json:"error,omitempty"`
}

type Profile struct {
	UUID     string `json:"uuid"`
	Username string `json:"username"`
}

type ProfilesResponse struct {
	Profiles []Profile `json:"profiles"`
}

type ProxyConfig struct {
	URL      string `json:"url,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type StartupConfig struct {
	Jar           string       `json:"jar"`
	JVMArguments  string       `json:"jvm_arguments"`
	GameArguments string       `json:"game_arguments"`
	AutoRestart   *bool        `json:"autorestart"`
	Proxy         *ProxyConfig `json:"proxy,omitempty"`
}

type SessionRequest struct {
	UUID string `json:"uuid"`
}

type SessionResponse struct {
	SessionToken  string `json:"sessionToken"`
	IdentityToken string `json:"identityToken"`
	ExpiresAt     string `json:"expiresAt"`
}

var (
	httpClient *http.Client
	authData   AuthData
	authMutex  sync.RWMutex
)

const (
	encryptionSalt   = "hytale-starter-auth-v1"
	pbkdf2Iterations = 100000
	keyLength        = 32
)

func getMachineID() (string, error) {
	switch runtime.GOOS {
	case "windows":
		return getWindowsMachineID()
	case "linux":
		return getLinuxMachineID()
	case "darwin":
		return getMacMachineID()
	default:
		return "", fmt.Errorf("unsupported operating system: %s", runtime.GOOS)
	}
}

func getWindowsMachineID() (string, error) {
	// Try registry via PowerShell
	cmd := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography' -Name 'MachineGuid').MachineGuid")
	output, err := cmd.Output()
	if err == nil {
		id := strings.TrimSpace(string(output))
		if id != "" {
			return id, nil
		}
	}

	// Try Win32_ComputerSystemProduct UUID
	cmd = exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-CimInstance -Class Win32_ComputerSystemProduct).UUID")
	output, err = cmd.Output()
	if err == nil {
		id := strings.TrimSpace(string(output))
		if id != "" && id != "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" {
			return id, nil
		}
	}

	// Try wmic as fallback
	cmd = exec.Command("wmic", "csproduct", "get", "UUID")
	output, err = cmd.Output()
	if err == nil {
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line != "" && line != "UUID" && line != "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" {
				return line, nil
			}
		}
	}

	return "", fmt.Errorf("failed to retrieve Windows machine ID")
}

func getLinuxMachineID() (string, error) {
	// Try /etc/machine-id first
	paths := []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
		"/sys/class/dmi/id/product_uuid",
	}

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err == nil {
			id := strings.TrimSpace(string(data))
			if id != "" {
				return id, nil
			}
		}
	}

	// Try dmidecode as fallback
	cmd := exec.Command("dmidecode", "-s", "system-uuid")
	output, err := cmd.Output()
	if err == nil {
		id := strings.TrimSpace(string(output))
		if id != "" {
			return id, nil
		}
	}

	return "", fmt.Errorf("failed to retrieve Linux machine ID")
}

func getMacMachineID() (string, error) {
	// Try ioreg first
	cmd := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	output, err := cmd.Output()
	if err == nil {
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			if strings.Contains(line, "IOPlatformUUID") {
				parts := strings.Split(line, "=")
				if len(parts) == 2 {
					id := strings.TrimSpace(parts[1])
					id = strings.Trim(id, "\"")
					if id != "" {
						return id, nil
					}
				}
			}
		}
	}

	// Try system_profiler as fallback
	cmd = exec.Command("/usr/sbin/system_profiler", "SPHardwareDataType")
	output, err = cmd.Output()
	if err == nil {
		lines := strings.Split(string(output), "\n")
		for _, line := range lines {
			if strings.Contains(line, "Hardware UUID") {
				parts := strings.Split(line, ":")
				if len(parts) == 2 {
					id := strings.TrimSpace(parts[1])
					if id != "" {
						return id, nil
					}
				}
			}
		}
	}

	return "", fmt.Errorf("failed to retrieve macOS machine ID")
}

func deriveKey(machineID string) []byte {
	return pbkdf2.Key([]byte(machineID), []byte(encryptionSalt), pbkdf2Iterations, keyLength, sha256.New)
}

func encrypt(plaintext []byte, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func decrypt(encryptedBase64 string, key []byte) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(encryptedBase64)
	if err != nil {
		return nil, fmt.Errorf("failed to decode base64: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	if len(ciphertext) < gcm.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce := ciphertext[:gcm.NonceSize()]
	ciphertext = ciphertext[gcm.NonceSize():]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}

	return plaintext, nil
}

func configureHTTPClient(proxyConfig *ProxyConfig) error {
	transport := &http.Transport{}

	var proxyURL *url.URL
	var err error

	if proxyConfig != nil && proxyConfig.URL != "" {
		proxyURL, err = url.Parse(proxyConfig.URL)
		if err != nil {
			return fmt.Errorf("invalid proxy URL in config: %w", err)
		}

		if proxyConfig.Username != "" && proxyURL.User == nil {
			if proxyConfig.Password != "" {
				proxyURL.User = url.UserPassword(proxyConfig.Username, proxyConfig.Password)
			} else {
				proxyURL.User = url.User(proxyConfig.Username)
			}
		}

		transport.Proxy = http.ProxyURL(proxyURL)
		fmt.Printf("Using proxy from config: %s\n", proxyConfig.URL)
	} else {
		envProxy := os.Getenv("HTTPS_PROXY")
		if envProxy == "" {
			envProxy = os.Getenv("https_proxy")
		}
		if envProxy == "" {
			envProxy = os.Getenv("HTTP_PROXY")
		}
		if envProxy == "" {
			envProxy = os.Getenv("http_proxy")
		}

		if envProxy != "" {
			proxyURL, err = url.Parse(envProxy)
			if err != nil {
				return fmt.Errorf("invalid proxy URL in environment: %w", err)
			}
			transport.Proxy = http.ProxyURL(proxyURL)
			fmt.Printf("Using proxy from environment: %s\n", envProxy)
		} else {
			transport.Proxy = nil
		}
	}

	httpClient = &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
	}

	return nil
}

func main() {
	// Command-line flags
	jarFlag := flag.String("jar", "", "Path to the server JAR file")
	jvmArgsFlag := flag.String("jvm-arguments", "", "JVM arguments")
	gameArgsFlag := flag.String("game-arguments", "", "Game arguments")
	autoRestartFlag := flag.String("autorestart", "", "Auto-restart on clean exit (true/false)")
	proxyURLFlag := flag.String("proxy-url", "", "Proxy URL")
	proxyUserFlag := flag.String("proxy-username", "", "Proxy username")
	proxyPassFlag := flag.String("proxy-password", "", "Proxy password")
	flag.Parse()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	startupConfig, err := loadStartupConfig()
	if err != nil {
		fmt.Printf("Failed to load startup.json: %v\n", err)
		os.Exit(1)
	}

	// Override config with command-line arguments
	if *jarFlag != "" {
		startupConfig.Jar = *jarFlag
	}
	if *jvmArgsFlag != "" {
		startupConfig.JVMArguments = *jvmArgsFlag
	}
	if *gameArgsFlag != "" {
		startupConfig.GameArguments = *gameArgsFlag
	}
	if *autoRestartFlag != "" {
		autoRestart := strings.ToLower(*autoRestartFlag) == "true"
		startupConfig.AutoRestart = &autoRestart
	}
	if *proxyURLFlag != "" {
		if startupConfig.Proxy == nil {
			startupConfig.Proxy = &ProxyConfig{}
		}
		startupConfig.Proxy.URL = *proxyURLFlag
	}
	if *proxyUserFlag != "" {
		if startupConfig.Proxy == nil {
			startupConfig.Proxy = &ProxyConfig{}
		}
		startupConfig.Proxy.Username = *proxyUserFlag
	}
	if *proxyPassFlag != "" {
		if startupConfig.Proxy == nil {
			startupConfig.Proxy = &ProxyConfig{}
		}
		startupConfig.Proxy.Password = *proxyPassFlag
	}

	if err := configureHTTPClient(startupConfig.Proxy); err != nil {
		fmt.Printf("Failed to configure HTTP client: %v\n", err)
		os.Exit(1)
	}

	if err := loadOrCreateAuth(); err != nil {
		fmt.Printf("Authentication error: %v\n", err)
		os.Exit(1)
	}

	if authData.ProfileUUID == "" {
		if err := selectProfile(); err != nil {
			fmt.Printf("Profile selection error: %v\n", err)
			os.Exit(1)
		}
	}

	go tokenRefreshLoop(ctx)
	runServerLoop(ctx, cancel, sigChan, startupConfig)
}

func loadOrCreateAuth() error {
	data, err := os.ReadFile(authFile)
	if err != nil {
		if os.IsNotExist(err) {
			return performDeviceAuth()
		}
		return fmt.Errorf("failed to read auth file: %w", err)
	}

	machineID, err := getMachineID()
	if err != nil {
		return fmt.Errorf("failed to get machine ID for decryption: %w", err)
	}

	key := deriveKey(machineID)

	decrypted, err := decrypt(string(data), key)
	if err != nil {
		fmt.Println("Failed to decrypt auth file (may be from different machine or corrupted), starting new device auth...")
		return performDeviceAuth()
	}

	if err := json.Unmarshal(decrypted, &authData); err != nil {
		fmt.Println("Failed to parse decrypted auth data, starting new device auth...")
		return performDeviceAuth()
	}

	if time.Now().Add(10 * time.Minute).After(authData.ExpiresAt) {
		fmt.Println("Token expired or expiring soon, refreshing...")
		if err := refreshToken(); err != nil {
			fmt.Println("Refresh failed, starting new device auth...")
			return performDeviceAuth()
		}
	}

	return nil
}

func performDeviceAuth() error {
	formData := url.Values{
		"client_id": {clientID},
		"scope":     {"openid offline auth:server"},
	}

	resp, err := httpClient.PostForm(oauthDeviceAuthURL, formData)
	if err != nil {
		return fmt.Errorf("device auth request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("device auth failed with status %d: %s", resp.StatusCode, string(body))
	}

	var deviceResp DeviceAuthResponse
	if err := json.NewDecoder(resp.Body).Decode(&deviceResp); err != nil {
		return fmt.Errorf("failed to parse device auth response: %w", err)
	}

	fmt.Println("\n=== Authentication Required ===")
	fmt.Printf("Please visit: %s\n", deviceResp.VerificationURIComplete)
	fmt.Println("Waiting for authentication...")

	interval := time.Duration(deviceResp.Interval) * time.Second
	if interval < time.Second {
		interval = 5 * time.Second
	}

	for {
		time.Sleep(interval)

		tokenResp, err := pollForToken(deviceResp.DeviceCode)
		if err != nil {
			return err
		}

		if tokenResp.Error == "authorization_pending" {
			continue
		}

		if tokenResp.Error == "slow_down" {
			interval += 5 * time.Second
			continue
		}

		if tokenResp.Error != "" {
			return fmt.Errorf("token error: %s", tokenResp.Error)
		}

		if tokenResp.AccessToken != "" {
			authData.AccessToken = tokenResp.AccessToken
			authData.RefreshToken = tokenResp.RefreshToken
			authData.ExpiresAt = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)

			if err := saveAuthData(); err != nil {
				return err
			}

			fmt.Println("Authentication successful!")
			return nil
		}
	}
}

func pollForToken(deviceCode string) (*TokenResponse, error) {
	formData := url.Values{
		"client_id":   {clientID},
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
	}

	resp, err := httpClient.PostForm(oauthTokenURL, formData)
	if err != nil {
		return nil, fmt.Errorf("token poll request failed: %w", err)
	}
	defer resp.Body.Close()

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to parse token response: %w", err)
	}

	return &tokenResp, nil
}

func refreshToken() error {
	authMutex.Lock()
	defer authMutex.Unlock()

	formData := url.Values{
		"client_id":     {clientID},
		"grant_type":    {"refresh_token"},
		"refresh_token": {authData.RefreshToken},
	}

	resp, err := httpClient.PostForm(oauthTokenURL, formData)
	if err != nil {
		return fmt.Errorf("token refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("token refresh failed with status %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp TokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return fmt.Errorf("failed to parse refresh response: %w", err)
	}

	if tokenResp.Error != "" {
		return fmt.Errorf("refresh error: %s", tokenResp.Error)
	}

	authData.AccessToken = tokenResp.AccessToken
	if tokenResp.RefreshToken != "" {
		authData.RefreshToken = tokenResp.RefreshToken
	}
	authData.ExpiresAt = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)

	return saveAuthData()
}

func saveAuthData() error {
	machineID, err := getMachineID()
	if err != nil {
		return fmt.Errorf("failed to get machine ID for encryption: %w", err)
	}

	key := deriveKey(machineID)

	data, err := json.Marshal(authData)
	if err != nil {
		return fmt.Errorf("failed to marshal auth data: %w", err)
	}

	encrypted, err := encrypt(data, key)
	if err != nil {
		return fmt.Errorf("failed to encrypt auth data: %w", err)
	}

	if err := os.WriteFile(authFile, []byte(encrypted), 0600); err != nil {
		return fmt.Errorf("failed to write auth file: %w", err)
	}

	return nil
}

func getAccessToken() string {
	authMutex.RLock()
	defer authMutex.RUnlock()
	return authData.AccessToken
}

func selectProfile() error {
	req, err := http.NewRequest("GET", profilesURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create profiles request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+getAccessToken())

	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("profiles request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("profiles request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var profilesResp ProfilesResponse
	if err := json.NewDecoder(resp.Body).Decode(&profilesResp); err != nil {
		return fmt.Errorf("failed to parse profiles response: %w", err)
	}

	if len(profilesResp.Profiles) == 0 {
		return fmt.Errorf("no profiles found on this account")
	}

	var selectedProfile Profile

	if len(profilesResp.Profiles) == 1 {
		selectedProfile = profilesResp.Profiles[0]
		fmt.Printf("Using profile: %s (%s)\n", selectedProfile.Username, selectedProfile.UUID)
	} else {
		fmt.Println("\n=== Select a Profile ===")
		for i, p := range profilesResp.Profiles {
			fmt.Printf("[%d] %s (%s)\n", i+1, p.Username, p.UUID)
		}

		reader := bufio.NewReader(os.Stdin)
		for {
			fmt.Print("Enter profile number: ")
			input, _ := reader.ReadString('\n')
			input = strings.TrimSpace(input)

			var choice int
			if _, err := fmt.Sscanf(input, "%d", &choice); err != nil || choice < 1 || choice > len(profilesResp.Profiles) {
				fmt.Println("Invalid selection, please try again.")
				continue
			}

			selectedProfile = profilesResp.Profiles[choice-1]
			break
		}
		fmt.Printf("Selected profile: %s (%s)\n", selectedProfile.Username, selectedProfile.UUID)
	}

	authMutex.Lock()
	authData.ProfileUUID = selectedProfile.UUID
	authData.Username = selectedProfile.Username
	authMutex.Unlock()

	return saveAuthData()
}

func loadStartupConfig() (*StartupConfig, error) {
	data, err := os.ReadFile(startupFile)
	if err != nil {
		if os.IsNotExist(err) {
			autoRestartDefault := true
			defaultConfig := &StartupConfig{
				Jar:           "HytaleServer.jar",
				JVMArguments:  "",
				GameArguments: "",
				AutoRestart:   &autoRestartDefault,
				Proxy:         nil,
			}
			configData, _ := json.MarshalIndent(defaultConfig, "", "  ")
			if err := os.WriteFile(startupFile, configData, 0644); err != nil {
				return nil, fmt.Errorf("failed to create default startup.json: %w", err)
			}
			fmt.Println("Created default startup.json")
			return defaultConfig, nil
		}
		return nil, fmt.Errorf("failed to read startup.json: %w", err)
	}

	var config StartupConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return nil, fmt.Errorf("failed to parse startup.json: %w", err)
	}

	return &config, nil
}

func createGameSession() (*SessionResponse, error) {
	authMutex.RLock()
	profileUUID := authData.ProfileUUID
	accessToken := authData.AccessToken
	authMutex.RUnlock()

	sessionReq := SessionRequest{UUID: profileUUID}
	reqBody, err := json.Marshal(sessionReq)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal session request: %w", err)
	}

	req, err := http.NewRequest("POST", sessionURL, strings.NewReader(string(reqBody)))
	if err != nil {
		return nil, fmt.Errorf("failed to create session request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("session request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("session request failed with status %d: %s", resp.StatusCode, string(body))
	}

	var sessionResp SessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sessionResp); err != nil {
		return nil, fmt.Errorf("failed to parse session response: %w", err)
	}

	return &sessionResp, nil
}

func tokenRefreshLoop(ctx context.Context) {
	for {
		authMutex.RLock()
		expiresAt := authData.ExpiresAt
		authMutex.RUnlock()

		refreshTime := expiresAt.Add(-10 * time.Minute)
		sleepDuration := time.Until(refreshTime)

		if sleepDuration <= 0 {
			fmt.Println("Refreshing access token...")
			if err := refreshToken(); err != nil {
				fmt.Printf("Token refresh failed: %v\n", err)
			} else {
				fmt.Println("Access token refreshed successfully")
			}
			sleepDuration = time.Minute
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(sleepDuration):
			fmt.Println("Refreshing access token...")
			if err := refreshToken(); err != nil {
				fmt.Printf("Token refresh failed: %v\n", err)
			} else {
				fmt.Println("Access token refreshed successfully")
			}
		}
	}
}

func runServerLoop(ctx context.Context, cancel context.CancelFunc, sigChan chan os.Signal, config *StartupConfig) {
	var cmd *exec.Cmd
	var cmdMutex sync.Mutex

	for {
		fmt.Println("Creating game session...")
		session, err := createGameSession()
		if err != nil {
			fmt.Printf("Failed to create game session: %v\n", err)
			fmt.Println("Retrying in 10 seconds...")

			select {
			case <-ctx.Done():
				return
			case sig := <-sigChan:
				fmt.Printf("\nReceived %v, shutting down...\n", sig)
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		authMutex.RLock()
		ownerUUID := authData.ProfileUUID
		authMutex.RUnlock()

		args := []string{}

		if config.JVMArguments != "" {
			jvmArgs := strings.Fields(config.JVMArguments)
			args = append(args, jvmArgs...)
		}

		jarFile := config.Jar
		if jarFile == "" {
			jarFile = "HytaleServer.jar"
		}
		args = append(args, "-jar", jarFile)

		if config.GameArguments != "" {
			gameArgs := strings.Fields(config.GameArguments)
			args = append(args, gameArgs...)
		}

		args = append(args,
			"--session-token", session.SessionToken,
			"--identity-token", session.IdentityToken,
			"--owner-uuid", ownerUUID,
		)

		cmdMutex.Lock()
		cmd = exec.CommandContext(ctx, "java", args...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin
		cmdMutex.Unlock()

		fmt.Println("Starting Hytale Server...")
		displayArgs := make([]string, len(args))
		copy(displayArgs, args)
		for i := range displayArgs {
			if i > 0 && (args[i-1] == "--session-token" || args[i-1] == "--identity-token") {
				displayArgs[i] = "**********"
			}
		}
		fmt.Printf("Command: java %s\n", strings.Join(displayArgs, " "))

		err = cmd.Start()
		if err != nil {
			fmt.Printf("Failed to start server: %v\n", err)
			fmt.Println("Retrying in 10 seconds...")

			select {
			case <-ctx.Done():
				return
			case sig := <-sigChan:
				fmt.Printf("\nReceived %v, shutting down...\n", sig)
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		processDone := make(chan error, 1)
		go func() {
			processDone <- cmd.Wait()
		}()

		select {
		case sig := <-sigChan:
			fmt.Printf("\nReceived %v, gracefully shutting down server...\n", sig)

			cmdMutex.Lock()
			if cmd.Process != nil {
				cmd.Process.Signal(os.Interrupt)

				select {
				case <-processDone:
					fmt.Println("Server stopped gracefully")
				case <-time.After(30 * time.Second):
					fmt.Println("Force killing server...")
					cmd.Process.Kill()
				}
			}
			cmdMutex.Unlock()

			cancel()
			return

		case err := <-processDone:
			if ctx.Err() != nil {
				return
			}

			if err != nil {
				fmt.Printf("Server crashed: %v\n", err)
			} else {
				fmt.Println("Server stopped")
				// Check if autorestart is disabled for clean exits
				if config.AutoRestart != nil && !*config.AutoRestart {
					fmt.Println("Autorestart is disabled, exiting...")
					return
				}
			}

			fmt.Println("Restarting in 10 seconds...")

			select {
			case <-ctx.Done():
				return
			case sig := <-sigChan:
				fmt.Printf("\nReceived %v, shutting down...\n", sig)
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}
	}
}
