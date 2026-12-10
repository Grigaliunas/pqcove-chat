#!/usr/bin/env python3
"""Installs the Mac App Store provisioning profile for PQCove.

    ASC_KEY_ID=... ASC_ISSUER_ID=... scripts/mac-store-profile.py

Looks the profile up in the developer account through the App Store Connect
API, creates it when it does not exist yet, and writes it where Xcode looks
for profiles. Prints the profile name, which `release.sh macos` signs with.

The profile is tied to the "Apple Distribution" certificate in this Mac's
keychain. Run it again after that certificate is renewed.
"""

import base64
import json
import os
import pathlib
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import NoReturn

BUNDLE_ID = "org.pqcove.chat"
PROFILE_NAME = "PQCove Mac App Store"
API = "https://api.appstoreconnect.apple.com"
INSTALL_DIR = pathlib.Path.home() / "Library/Developer/Xcode/UserData/Provisioning Profiles"


def fail(message: str) -> NoReturn:
    sys.exit(f"mac-store-profile: {message}")


def token() -> str:
    key_id = os.environ.get("ASC_KEY_ID")
    issuer = os.environ.get("ASC_ISSUER_ID")
    if not key_id or not issuer:
        fail("set ASC_KEY_ID and ASC_ISSUER_ID (see scripts/release.sh)")
    # altool reads the key from ~/.appstoreconnect/private_keys/AuthKey_<id>.p8.
    result = subprocess.run(
        ["xcrun", "altool", "--generate-jwt", "--apiKey", key_id, "--apiIssuer", issuer],
        capture_output=True, text=True,
    )
    words = (result.stdout + result.stderr).split()
    tokens = [word for word in words if word.startswith("eyJ") and word.count(".") == 2]
    if not tokens:
        fail("altool did not return a token; check the API key")
    return tokens[-1]


def call(bearer: str, method: str, path: str, body: dict | None = None) -> dict:
    request = urllib.request.Request(
        API + path,
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
        headers={"Authorization": f"Bearer {bearer}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request) as response:
            return json.loads(response.read())
    except urllib.error.HTTPError as error:
        fail(f"{method} {path} returned {error.code}: {error.read().decode()[:600]}")


def local_distribution_serial() -> str:
    pem = subprocess.run(
        ["security", "find-certificate", "-c", "Apple Distribution", "-p"],
        capture_output=True, text=True,
    ).stdout
    if not pem:
        fail('no "Apple Distribution" certificate in the keychain')
    serial = subprocess.run(
        ["openssl", "x509", "-noout", "-serial"], input=pem, capture_output=True, text=True,
    ).stdout
    return serial.strip().removeprefix("serial=").upper()


def main() -> None:
    bearer = token()

    bundles = call(bearer, "GET", f"/v1/bundleIds?filter[identifier]={BUNDLE_ID}")["data"]
    bundle = next((b for b in bundles if b["attributes"]["identifier"] == BUNDLE_ID), None)
    if bundle is None:
        fail(f"bundle ID {BUNDLE_ID} is not registered in the developer account")

    serial = local_distribution_serial()
    certificates = call(bearer, "GET", "/v1/certificates?filter[certificateType]=DISTRIBUTION&limit=200")["data"]
    certificate = next(
        (c for c in certificates if c["attributes"]["serialNumber"].upper() == serial), None
    )
    if certificate is None:
        fail("the Apple Distribution certificate in the keychain is not in the developer account")

    # Profile names are unique per account, so the name alone finds it. A
    # profile made for another certificate or bundle ID is not reused.
    found = call(
        bearer, "GET",
        "/v1/profiles?filter[profileType]=MAC_APP_STORE&filter[profileState]=ACTIVE"
        f"&filter[name]={urllib.parse.quote(PROFILE_NAME)}&include=bundleId,certificates&limit=200",
    )["data"]
    profile = next(
        (
            p for p in found
            if p["attributes"]["name"] == PROFILE_NAME
            and (p["relationships"]["bundleId"].get("data") or {}).get("id") == bundle["id"]
            and any(c["id"] == certificate["id"] for c in p["relationships"]["certificates"].get("data", []))
        ),
        None,
    )
    if profile is None:
        profile = call(bearer, "POST", "/v1/profiles", {
            "data": {
                "type": "profiles",
                "attributes": {"name": PROFILE_NAME, "profileType": "MAC_APP_STORE"},
                "relationships": {
                    "bundleId": {"data": {"type": "bundleIds", "id": bundle["id"]}},
                    "certificates": {"data": [{"type": "certificates", "id": certificate["id"]}]},
                },
            }
        })["data"]
        print(f"Created profile {PROFILE_NAME}", file=sys.stderr)

    attributes = profile["attributes"]
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    target = INSTALL_DIR / f"{attributes['uuid']}.provisionprofile"
    target.write_bytes(base64.b64decode(attributes["profileContent"]))
    print(f"Installed {target.name}, valid until {attributes['expirationDate'][:10]}", file=sys.stderr)
    print(attributes["name"])


if __name__ == "__main__":
    main()
