// swift-tools-version: 6.1
import PackageDescription

let package = Package(
    name: "CyberDefenceCore",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "CyberDefenceCore", targets: ["CyberDefenceCore"])
    ],
    targets: [
        .target(name: "CyberDefenceCore"),
        .testTarget(name: "CyberDefenceCoreTests", dependencies: ["CyberDefenceCore"])
    ]
)
