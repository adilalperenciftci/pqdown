# Conformance fixtures

Start the main TLS farm, then add the Go P-384, pure ML-KEM, and AWS-LC fixtures:

```sh
sudo ./farm/start.sh /tmp/pqdown-certs
sudo ./farm/conformance/start-extra.sh /tmp/pqdown-certs
./farm/conformance/run.sh ./pqdown /tmp/pqdown-certs /tmp/pqdown-conformance-results
```

The extra servers listen on loopback ports 8485-8487. AWS-LC is built from release tag v5.16.0 at commit `aadfbaa4c5d9ca44715cba9848157354c56c21bb`. Its CMake build uses `-DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF -DDISABLE_GO=ON`. The server enables `X25519MLKEM768:X25519` in TLS 1.3. The Go fixtures use the pinned `pqdown-go:1.27.4` image from the main farm.

The runner writes one JSON result for C1-C7 and one TLS B1 transcript result per fixture. It prints C8 from B1. Stop the extra containers with `sudo docker rm -f pqdown-go-p384 pqdown-go-pure pqdown-aws-lc` when done.
