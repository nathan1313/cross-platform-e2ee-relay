// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "RelayE2EE",
    platforms: [
        .macOS(.v13),
        .iOS(.v16),
    ],
    products: [
        .library(
            name: "RelayE2EE",
            targets: ["RelayE2EE"]
        ),
    ],
    targets: [
        .target(
            name: "RelayE2EE"
        ),
        .testTarget(
            name: "RelayE2EETests",
            dependencies: ["RelayE2EE"]
        ),
    ]
)
