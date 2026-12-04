# Recording

With the fixture containers running, set `CERT_DIR` to their generated certificate directory and put the built `pqdown` binary on `PATH`. Run `asciinema rec --overwrite -c './recording/demo.sh' recording/demo.cast`, then `python3 recording/render.py recording/demo.cast recording/demo.svg`. The script shows one policy failure and one pass using only local fixture servers. The captured run takes less than 40 seconds.
