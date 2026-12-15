package audit

type Recipe struct {
	Server  string `json:"server"`
	Version string `json:"tested_version"`
	Fixture string `json:"farm_fixture"`
	Config  string `json:"config"`
}

func testedRemediation(policy Policy, protocol string, inv Inventory) []Recipe {
	if policy.Name == "cnsa-2.0" && protocol == "tls" {
		return []Recipe{{Server: "Go crypto/tls", Version: "1.27.5", Fixture: "mldsa87-leaf-mldsa87-ca", Config: "MinVersion: tls.VersionTLS13\nMaxVersion: tls.VersionTLS13\nCurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}\nLeaf and intermediate keys: ML-DSA-87"}}
	}
	if policy.Name == "cnsa-2.0" || (len(inv.AcceptedPQ) != 0 && len(inv.AcceptedClassical) == 0 && inv.TLS12 != "accepted") {
		return nil
	}
	if protocol == "ssh" {
		return []Recipe{{Server: "OpenSSH", Version: "10.2p1 Ubuntu-2ubuntu3.8", Fixture: "hybrid", Config: "KexAlgorithms mlkem768x25519-sha256"}}
	}
	if protocol != "tls" {
		return nil
	}
	return []Recipe{
		{Server: "nginx", Version: "1.30.8", Fixture: "nginx-only", Config: "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;"},
		{Server: "Apache httpd", Version: "2.4.66 Ubuntu 26.04", Fixture: "apache-pq", Config: "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768"},
		{Server: "HAProxy", Version: "3.3.19", Fixture: "haproxy-pq", Config: "ssl-default-bind-options ssl-min-ver TLSv1.3\nssl-default-bind-curves X25519MLKEM768"},
		{Server: "Caddy", Version: "2.11.9", Fixture: "caddy-pq", Config: "protocols tls1.3\ncurves x25519mlkem768"},
		{Server: "Envoy", Version: "1.37.0", Fixture: "envoy-pq", Config: "tls_minimum_protocol_version: TLSv1_3\necdh_curves: [X25519MLKEM768]"},
		{Server: "OpenSSL", Version: "3.6.5", Fixture: "openssl-config", Config: "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768"},
	}
}
