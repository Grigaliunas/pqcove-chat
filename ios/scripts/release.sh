#!/bin/zsh
# Archives PQCove for iOS and uploads the build to App Store Connect.
#
#   scripts/release.sh            archive only
#   scripts/release.sh --upload   archive, then upload to App Store Connect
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
set -euo pipefail

cd "$(dirname "$0")/.."
export DEVELOPER_DIR="${DEVELOPER_DIR:-/Applications/Xcode.app/Contents/Developer}"

# The repository may sit on an exFAT volume. AppleDouble sidecars break asset
# catalogs and code signing, so the build products stay on the system volume.
find . -name '._*' -delete
xcodegen generate
find . -name '._*' -delete

version=$(sed -n 's/^ *MARKETING_VERSION: *"\(.*\)"/\1/p' project.yml)
build=$(sed -n 's/^ *CURRENT_PROJECT_VERSION: *"\(.*\)"/\1/p' project.yml)
archive="$HOME/Library/Developer/Xcode/Archives/$(date +%Y-%m-%d)/PQCove $version ($build).xcarchive"
derived="${TMPDIR:-/tmp}/pqcove-ios-release"

auth=()
if [[ -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" ]]; then
  auth=(
    -allowProvisioningUpdates
    -authenticationKeyPath "${ASC_KEY_PATH:-$HOME/.appstoreconnect/private_keys/AuthKey_$ASC_KEY_ID.p8}"
    -authenticationKeyID "$ASC_KEY_ID"
    -authenticationKeyIssuerID "$ASC_ISSUER_ID"
  )
elif [[ "${1:-}" == "--upload" ]]; then
  auth=(-allowProvisioningUpdates)
fi

rm -rf "$archive"
xcodebuild -project PQCove.xcodeproj -scheme PQCove -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath "$derived" \
  -archivePath "$archive" "${auth[@]}" archive

echo "Archive: $archive"

if [[ "${1:-}" == "--upload" ]]; then
  xcodebuild -exportArchive -archivePath "$archive" \
    -exportOptionsPlist ExportOptions.plist \
    -exportPath "$derived/export" "${auth[@]}"
  echo "Uploaded PQCove $version ($build) to App Store Connect."
fi
