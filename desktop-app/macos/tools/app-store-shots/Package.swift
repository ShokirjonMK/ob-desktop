// swift-tools-version:6.0
// FAQAT LOKAL VOSITA (ilovaga kirmaydi): App Store skrinshotlari. Haqiqiy ObMac.StatusMenu / NSMenu'ni ishga tushirib, o'z oynalarini capture qiladi.
import PackageDescription

let package = Package(
    name: "ob-app-store-shots",
    platforms: [.macOS(.v14)],
    dependencies: [.package(name: "ObOvoz", path: "../..")],
    targets: [
        .executableTarget(name: "ob-app-store-shots",
                          dependencies: [.product(name: "ObMac", package: "ObOvoz"), .product(name: "ObCore", package: "ObOvoz")],
                          path: "Sources/ob-app-store-shots",
                          swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
