#!/bin/zsh
# Archives PQCove for iOS or macOS and uploads the build to App Store Connect.
#
#   scripts/release.sh [ios|macos] [--upload]
#
#   scripts/release.sh                  archive the iOS app
#   scripts/release.sh --upload         archive the iOS app, then upload it
#   scripts/release.sh macos            archive the Mac app
#   scripts/release.sh macos --upload   archive the Mac app, then upload it
#
# Uploading needs one of:
#   - an Apple ID added in Xcode > Settings > Accounts, or
#   - an App Store Connect API key:
#       ASC_KEY_ID      key identifier, e.g. ABC123DEF4
#       ASC_ISSUER_ID   issuer identifier (Users and Access > Integrations)
#       ASC_KEY_PATH    path to AuthKey_<id>.p8
#                       (default ~/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8)
#
# The app record for org.pqcove.chat must already exist in App Store Connect.
# Both apps share that bundle ID and so that one record.
#
# The Mac app is signed for the App Store from the start, with the profile
# "PQCove Mac App Store". Automatic signing would sign the archive for
# development first, and that only works on a Mac registered as a development
# device in the developer account. With an API key set, the profile is fetched
# (and created if it is missing) by scripts/mac-store-profile.py; without one
# it has to be installed already.
set -euo pipefail

platform=ios
upload=false
for argument in "$@"; do
  case "$argument" in
    ios|macos) platform="$argument" ;;
    --upload) upload=true ;;
    *) echo "usage: scripts/release.sh [ios|macos] [--upload]" >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

# The repository may sit on an exFAT volume. AppleDouble sidecars break asset
# catalogs and code signing, so the build products stay on the system volume.
find . -name '._*' -delete
xcodegen generate
find . -name '._*' -delete

mac_profile="PQCove Mac App Store"
signing=()
if [[ "$platform" == macos ]]; then
  scheme=PQCoveMac
  destination='generic/platform=macOS'
  export_options=ExportOptions-macOS.plist
  label="PQCove macOS"
  signing=(
    CODE_SIGN_STYLE=Manual
    "CODE_SIGN_IDENTITY=Apple Distribution"
    "PROVISIONING_PROFILE_SPECIFIER=$mac_profile"
  )
  if [[ -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
    python3 scripts/mac-store-profile.py > /dev/null
  fi
else
  scheme=PQCove
  destination='generic/platform=iOS'
  export_options=ExportOptions.plist
  label="PQCove"
fi

settings=$(xcodebuild -project PQCove.xcodeproj -scheme "$scheme" -configuration Release -showBuildSettings 2>/dev/null)
version=$(print -r -- "$settings" | awk '$1 == "MARKETING_VERSION" { print $3; exit }')
build=$(print -r -- "$settings" | awk '$1 == "CURRENT_PROJECT_VERSION" { print $3; exit }')
archive="$HOME/Library/Developer/Xcode/Archives/$(date +%Y-%m-%d)/$label $version ($build).xcarchive"
derived="${TMPDIR:-/tmp}/pqcove-$platform-release"

auth=()
if [[ -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
  auth=(
    -allowProvisioningUpdates
    -authenticationKeyPath "${ASC_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8}"
    -authenticationKeyID "$ASC_KEY_ID"
    -authenticationKeyIssuerID "$ASC_ISSUER_ID"
  )
elif $upload; then
  auth=(-allowProvisioningUpdates)
fi

rm -rf "$archive"
xcodebuild -project PQCove.xcodeproj -scheme "$scheme" -configuration Release \
  -destination "$destination" -derivedDataPath "$derived" \
  -archivePath "$archive" "${auth[@]}" "${signing[@]}" archive

echo "Archive: $archive"

if $upload; then
  rm -rf "$derived/export"
  xcodebuild -exportArchive -archivePath "$archive" \
    -exportOptionsPlist "$export_options" \
    -exportPath "$derived/export" "${auth[@]}"
  echo "Uploaded $label $version ($build) to App Store Connect."
fi
