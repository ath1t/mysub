# GeoIP source

Source: ipinfo.zip country.mmdb, weekly release. Trusted because manifest.json publishes SHA-256 + size per release; update.py verifies checksum before use and fails closed (previous outputs preserved) on mismatch/truncation. Workflow must download country.mmdb to geo.mmdb from https://ipinfo.zip/download/country.mmdb (dated URL from manifest preferred).
