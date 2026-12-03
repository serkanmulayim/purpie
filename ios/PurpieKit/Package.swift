// swift-tools-version: 6.0
// Purpie's protocol, crypto and storage code, shared by the iOS app and its tests (which also run on macOS).
import PackageDescription

let package = Package(
    name: "PurpieKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "PurpieKit", targets: ["PurpieKit"])],
    targets: [
        .target(name: "PurpieKit"),
        .testTarget(name: "PurpieKitTests", dependencies: ["PurpieKit"], resources: [.copy("Resources")]),
    ]
)
