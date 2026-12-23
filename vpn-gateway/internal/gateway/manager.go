package gateway

import (
 "context"
 "crypto/subtle"
 "encoding/base64"
 "encoding/json"
 "errors"
 "fmt"
 "net/netip"
 "os"
 "path/filepath"
 "sort"
 "strings"
 "sync"
 "time"
)

var (
	ErrPeerConflict = errors.New("VPN peer conflict")
	ErrInvalidPeerRequest = errors.New("invalid VPN peer request")
	ErrPeerNotFound = errors.New("VPN peer not found")
)

type Runner interface { Run(context.Context, string, ...string) ([]byte, error) }
type Config struct {
 Interface string
 ClientPrefix netip.Prefix
 ServerAddress netip.Addr
 ClientIPv6Prefix netip.Prefix
 ServerIPv6Address netip.Addr
 ServerPublicKey string
 Endpoint string
 AllowedIPs []string
 DNSServers []string
 MTU int
 StateFile string
}
type Peer struct {
 DeviceID string `json:"device_id"`
 PublicKey string `json:"public_key"`
 Address string `json:"address"`
 AddressIPv6 string `json:"address_ipv6"`
 ExpiresAt time.Time `json:"expires_at"`
}
type Provisioning struct {
 ServerPublicKey string `json:"server_public_key"`
 Endpoint string `json:"endpoint"`
 Addresses []string `json:"addresses"`
 AllowedIPs []string `json:"allowed_ips"`
 DNSServers []string `json:"dns_servers"`
 MTU int `json:"mtu"`
}
type Manager struct { cfg Config; runner Runner; mu sync.Mutex; peers map[string]Peer }

func NewManager(cfg Config, runner Runner) (*Manager, error) {
 if cfg.Interface == "" || strings.ContainsAny(cfg.Interface, " /\t\n") ||
  !cfg.ClientPrefix.IsValid() || !cfg.ClientPrefix.Addr().Is4() || cfg.ClientPrefix.Bits() < 16 || cfg.ClientPrefix.Bits() > 30 || !cfg.ClientPrefix.Addr().IsPrivate() || cfg.ClientPrefix != cfg.ClientPrefix.Masked() ||
  !cfg.ServerAddress.Is4() || !cfg.ServerAddress.IsPrivate() || !cfg.ClientPrefix.Contains(cfg.ServerAddress) || !usableHost(cfg.ClientPrefix, cfg.ServerAddress) ||
  !cfg.ClientIPv6Prefix.IsValid() || !cfg.ClientIPv6Prefix.Addr().Is6() || cfg.ClientIPv6Prefix.Bits() != 64 || !cfg.ClientIPv6Prefix.Addr().IsPrivate() || cfg.ClientIPv6Prefix != cfg.ClientIPv6Prefix.Masked() ||
  !cfg.ServerIPv6Address.Is6() || cfg.ServerIPv6Address.Is4In6() || !cfg.ServerIPv6Address.IsPrivate() || cfg.ServerIPv6Address.IsUnspecified() || cfg.ServerIPv6Address.IsMulticast() || cfg.ServerIPv6Address.IsLinkLocalUnicast() || !cfg.ClientIPv6Prefix.Contains(cfg.ServerIPv6Address) || cfg.ServerIPv6Address == cfg.ClientIPv6Prefix.Masked().Addr() ||
  !validPublicKey(cfg.ServerPublicKey) || cfg.Endpoint == "" || len(cfg.AllowedIPs) == 0 || len(cfg.DNSServers) == 0 ||
  cfg.MTU < 1280 || cfg.MTU > 9000 || cfg.StateFile == "" || runner == nil {
  return nil, errors.New("invalid gateway configuration")
 }
 routes := make(map[string]bool, len(cfg.AllowedIPs))
 for _, value := range cfg.AllowedIPs {
  route, err := netip.ParsePrefix(value)
  if err != nil { return nil, fmt.Errorf("invalid allowed route: %w", err) }
  if routes[value] { return nil, errors.New("duplicate allowed route") }
  routes[value] = true
  if route == netip.MustParsePrefix("0.0.0.0/0") { continue }
  if route == netip.MustParsePrefix("::/0") { continue }
 }
 if !routes["0.0.0.0/0"] || !routes["::/0"] {
  return nil, errors.New("full-tunnel IPv4 and IPv6 default routes are required")
 }
 for _, value := range cfg.DNSServers { if _, err := netip.ParseAddr(value); err != nil { return nil, fmt.Errorf("invalid DNS server: %w", err) } }
 peers, err := loadPeers(cfg.StateFile, cfg.ClientPrefix, cfg.ServerAddress, cfg.ClientIPv6Prefix, cfg.ServerIPv6Address)
 if err != nil { return nil, err }
 return &Manager{cfg:cfg, runner:runner, peers:peers}, nil
}

func (m *Manager) Reconcile(ctx context.Context) error {
 m.mu.Lock(); defer m.mu.Unlock()
 if err := m.expirePeersLocked(ctx, time.Now()); err != nil { return err }
 for _, peer := range m.peers {
  if _, err := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", peer.PublicKey, "allowed-ips", peerAllowedIPs(peer), "persistent-keepalive", "25"); err != nil {
   return fmt.Errorf("could not restore persisted WireGuard peer: %w", err)
  }
 }
 return nil
}

func (m *Manager) Create(ctx context.Context, deviceID, publicKey string, expiresAt time.Time) (Provisioning, error) {
 if !validDeviceID(deviceID) || !validPublicKey(publicKey) { return Provisioning{}, ErrInvalidPeerRequest }
 m.mu.Lock(); defer m.mu.Unlock()
 now := time.Now()
 if !expiresAt.After(now) || expiresAt.After(now.Add(90*24*time.Hour+5*time.Minute)) { return Provisioning{}, ErrInvalidPeerRequest }
 expiresAt = expiresAt.UTC()
 if err := m.expirePeersLocked(ctx, now); err != nil { return Provisioning{}, err }
 for _, peer := range m.peers {
  if peer.DeviceID == deviceID {
   if peer.PublicKey != publicKey { return Provisioning{}, ErrPeerConflict }
   previousExpiry := peer.ExpiresAt
   peer.ExpiresAt = expiresAt
   m.peers[deviceID] = peer
   if err := savePeers(m.cfg.StateFile, m.peers); err != nil { peer.ExpiresAt = previousExpiry; m.peers[deviceID] = peer; return Provisioning{}, fmt.Errorf("peer expiry update failed: %w", err) }
   return m.provisioning(peer), nil
  }
  if peer.PublicKey == publicKey { return Provisioning{}, ErrPeerConflict }
 }
 address, err := m.allocateAddress(); if err != nil { return Provisioning{}, err }
 addressIPv6, err := m.allocateIPv6Address(); if err != nil { return Provisioning{}, err }
 peer := Peer{DeviceID:deviceID, PublicKey:publicKey, Address:address.String(), AddressIPv6:addressIPv6.String(), ExpiresAt:expiresAt}
 if _, err := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", publicKey, "allowed-ips", peerAllowedIPs(peer), "persistent-keepalive", "25"); err != nil {
  return Provisioning{}, fmt.Errorf("gateway peer configuration failed: %w", err)
 }
 m.peers[deviceID] = peer
 if err := savePeers(m.cfg.StateFile, m.peers); err != nil {
  delete(m.peers, deviceID)
  _, rollbackErr := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", publicKey, "remove")
  if rollbackErr != nil { return Provisioning{}, fmt.Errorf("peer state save failed and gateway rollback failed: %v; %w", rollbackErr, err) }
  return Provisioning{}, fmt.Errorf("peer state save failed: %w", err)
 }
 return m.provisioning(peer), nil
}

func (m *Manager) ExpirePeers(ctx context.Context) error {
 m.mu.Lock(); defer m.mu.Unlock()
 return m.expirePeersLocked(ctx, time.Now())
}

func (m *Manager) expirePeersLocked(ctx context.Context, now time.Time) error {
 type expiredPeer struct {
  deviceID string
  peer Peer
 }
 expired := make([]expiredPeer, 0)
 for deviceID, peer := range m.peers {
  if peer.ExpiresAt.After(now) { continue }
  if _, err := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", peer.PublicKey, "remove"); err != nil {
   for i := len(expired)-1; i >= 0; i-- {
    previous := expired[i].peer
    _, rollbackErr := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", previous.PublicKey, "allowed-ips", peerAllowedIPs(previous), "persistent-keepalive", "25")
    if rollbackErr != nil { return fmt.Errorf("expired peer cleanup failed and rollback failed: %v; %w", rollbackErr, err) }
   }
   return fmt.Errorf("could not remove expired VPN peer: %w", err)
  }
  expired = append(expired, expiredPeer{deviceID: deviceID, peer: peer})
 }
 if len(expired) == 0 { return nil }

 next := make(map[string]Peer, len(m.peers)-len(expired))
 for deviceID, peer := range m.peers {
  next[deviceID] = peer
 }
 for _, item := range expired { delete(next, item.deviceID) }
 if err := savePeers(m.cfg.StateFile, next); err != nil {
  for i := len(expired)-1; i >= 0; i-- {
   previous := expired[i].peer
   _, rollbackErr := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", previous.PublicKey, "allowed-ips", peerAllowedIPs(previous), "persistent-keepalive", "25")
   if rollbackErr != nil { return fmt.Errorf("expired peer state save failed and gateway rollback failed: %v; %w", rollbackErr, err) }
  }
  return fmt.Errorf("could not persist expired VPN peer cleanup: %w", err)
 }
 m.peers = next
 return nil
}

func (m *Manager) Delete(ctx context.Context, deviceID string) error {
 if !validDeviceID(deviceID) { return ErrInvalidPeerRequest }
 m.mu.Lock(); defer m.mu.Unlock()
 peer, ok := m.peers[deviceID]; if !ok { return ErrPeerNotFound }
 if _, err := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", peer.PublicKey, "remove"); err != nil { return fmt.Errorf("gateway peer removal failed: %w", err) }
 delete(m.peers, deviceID)
 if err := savePeers(m.cfg.StateFile, m.peers); err != nil {
  m.peers[deviceID] = peer
  _, rollbackErr := m.runner.Run(ctx, "wg", "set", m.cfg.Interface, "peer", peer.PublicKey, "allowed-ips", peerAllowedIPs(peer), "persistent-keepalive", "25")
  if rollbackErr != nil { return fmt.Errorf("peer state save failed and gateway rollback failed: %v; %w", rollbackErr, err) }
  return fmt.Errorf("peer state save failed: %w", err)
 }
 return nil
}

func (m *Manager) provisioning(peer Peer) Provisioning {
 return Provisioning{ServerPublicKey:m.cfg.ServerPublicKey, Endpoint:m.cfg.Endpoint, Addresses:[]string{peer.Address+"/32", peer.AddressIPv6+"/128"}, AllowedIPs:append([]string(nil),m.cfg.AllowedIPs...), DNSServers:append([]string(nil),m.cfg.DNSServers...), MTU:m.cfg.MTU}
}

func peerAllowedIPs(peer Peer) string { return peer.Address+"/32,"+peer.AddressIPv6+"/128" }

func (m *Manager) allocateIPv6Address() (netip.Addr, error) {
 used := map[string]bool{}
 for _, peer := range m.peers { used[peer.AddressIPv6] = true }
 candidate := m.cfg.ClientIPv6Prefix.Masked().Addr().Next()
 for attempts:=0; attempts<len(m.peers)+3; attempts++ {
  if candidate.IsValid() && m.cfg.ClientIPv6Prefix.Contains(candidate) && candidate != m.cfg.ServerIPv6Address && !used[candidate.String()] { return candidate,nil }
  candidate = candidate.Next()
 }
 return netip.Addr{}, errors.New("IPv6 VPN address pool is full")
}

func (m *Manager) allocateAddress() (netip.Addr, error) {
 base := m.cfg.ClientPrefix.Masked().Addr().As4()
 server := m.cfg.ServerAddress.As4()
 total := uint32(1) << (32-m.cfg.ClientPrefix.Bits())
 baseNumber := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
 serverNumber := uint32(server[0])<<24 | uint32(server[1])<<16 | uint32(server[2])<<8 | uint32(server[3])
 used := map[string]bool{}; for _, peer := range m.peers { used[peer.Address] = true }
 for offset:=uint32(1); offset<total-1; offset++ {
  candidate:=baseNumber+offset; if candidate==serverNumber { continue }
  address:=netip.AddrFrom4([4]byte{byte(candidate>>24),byte(candidate>>16),byte(candidate>>8),byte(candidate)})
  if !used[address.String()] { return address,nil }
 }
 return netip.Addr{}, errors.New("VPN address pool is full")
}

func loadPeers(path string, prefix netip.Prefix, server netip.Addr, prefix6 netip.Prefix, server6 netip.Addr) (map[string]Peer,error) {
 peers:=map[string]Peer{}; data,err:=os.ReadFile(path)
 if errors.Is(err,os.ErrNotExist) { return peers,nil }; if err!=nil { return nil,err }
 if len(data)>1<<20 { return nil,errors.New("VPN peer state exceeds size limit") }
 var rows []Peer; if err:=json.Unmarshal(data,&rows); err!=nil { return nil,fmt.Errorf("invalid VPN peer state: %w",err) }
 keys:=map[string]bool{}; addresses:=map[string]bool{}; addresses6:=map[string]bool{}; devices:=map[string]bool{}
 for _,peer:=range rows {
  address,parseErr:=netip.ParseAddr(peer.Address)
  address6,parseErr6:=netip.ParseAddr(peer.AddressIPv6)
  if !validDeviceID(peer.DeviceID)||!validPublicKey(peer.PublicKey)||peer.ExpiresAt.IsZero()||parseErr!=nil||!address.Is4()||!prefix.Contains(address)||!usableHost(prefix,address)||address==server||parseErr6!=nil||!address6.Is6()||address6.Is4In6()||!prefix6.Contains(address6)||address6==server6||address6==prefix6.Masked().Addr()||keys[peer.PublicKey]||addresses[peer.Address]||addresses6[peer.AddressIPv6]||devices[peer.DeviceID] { return nil,errors.New("VPN peer state contains invalid or duplicate records") }
  peers[peer.DeviceID]=peer; keys[peer.PublicKey]=true; addresses[peer.Address]=true; addresses6[peer.AddressIPv6]=true; devices[peer.DeviceID]=true
 }
 return peers,nil
}

func savePeers(path string, peers map[string]Peer) error {
 rows:=make([]Peer,0,len(peers)); for _,peer:=range peers { rows=append(rows,peer) }
 sort.Slice(rows,func(i,j int)bool{return rows[i].DeviceID<rows[j].DeviceID})
 data,err:=json.Marshal(rows); if err!=nil{return err}
 if err:=os.MkdirAll(filepath.Dir(path),0700);err!=nil{return err}
 file,err:=os.CreateTemp(filepath.Dir(path),".vpn-peers-*");if err!=nil{return err}
 temp:=file.Name();defer os.Remove(temp)
 if err:=file.Chmod(0600);err!=nil{file.Close();return err}
 if _,err:=file.Write(data);err!=nil{file.Close();return err}
 if err:=file.Sync();err!=nil{file.Close();return err}
 if err:=file.Close();err!=nil{return err}
 return os.Rename(temp,path)
}
func validPublicKey(value string) bool { decoded,err:=base64.StdEncoding.DecodeString(value);return err==nil&&len(decoded)==32&&base64.StdEncoding.EncodeToString(decoded)==value }
func validDeviceID(value string) bool {
 if len(value)!=36{return false}
 for i,char:=range value { if i==8||i==13||i==18||i==23 { if char!='-' {return false} } else if !((char>='0'&&char<='9')||(char>='a'&&char<='f')) {return false} }
 return true
}
func ConstantTimeTokenEqual(expected,supplied string) bool { if len(expected)!=len(supplied)||len(expected)==0{return false};return subtle.ConstantTimeCompare([]byte(expected),[]byte(supplied))==1 }

func usableHost(prefix netip.Prefix, address netip.Addr) bool {
 if !prefix.Contains(address) { return false }
 base := prefix.Masked().Addr().As4()
 candidate := address.As4()
 total := uint32(1) << (32-prefix.Bits())
 baseNumber := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
 number := uint32(candidate[0])<<24 | uint32(candidate[1])<<16 | uint32(candidate[2])<<8 | uint32(candidate[3])
 return number > baseNumber && number < baseNumber+total-1
}

func validInterfaceName(value string) bool {
	// Linux IFNAMSIZ includes the trailing NUL, so interface names are at most 15 bytes.
	if len(value) == 0 || len(value) > 15 || value[0] == '-' {
		return false
	}
	for _, char := range value {
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') ||
			(char >= '0' && char <= '9') || char == '_' || char == '.' || char == '-') {
			return false
		}
	}
	return true
}
