// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ZeroMobileKit",
    platforms: [
        .iOS(.v15),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "ZeroMobileKit",
            targets: ["ZeroMobileKit"]
        ),
    ],
    targets: [
        .binaryTarget(
            name: "ZeroCoreXCFramework",
            path: "out/ZeroCore.xcframework"
        ),
        .target(
            name: "ZeroCoreFFI",
            dependencies: ["ZeroCoreXCFramework"],
            path: "Sources/ZeroCoreFFI",
            publicHeadersPath: "include"
        ),
        .target(
            name: "ZeroMobileKit",
            dependencies: ["ZeroCoreFFI"],
            path: "Sources/ZeroMobileKit"
        ),
    ]
)
