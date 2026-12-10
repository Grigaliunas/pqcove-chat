// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "PQCoveKit",
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [
        .library(name: "PQCoveKit", targets: ["PQCoveKit"]),
    ],
    targets: [
        .target(name: "PQCoveKit"),
        // Command-line peer used to test against the Python client on a Mac.
        .executableTarget(name: "pqcove-interop", dependencies: ["PQCoveKit"]),
        .testTarget(name: "PQCoveKitTests", dependencies: ["PQCoveKit"]),
    ]
)
