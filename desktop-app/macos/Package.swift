// swift-tools-version:6.0
// Open Budget: macOS ilovasi (ObOvoz). Spec: desktop-app/spec (nusxa: desktop-app/macos/spec).
//
//  ObCore      platformadan mustaqil yadro (Foundation + CryptoKit | swift-crypto). Linux'da ham quriladi va testlanadi.
//  ObTestKit   FAQAT TEST: POSIX tarmoq transporti, soxta App Attest, mock gateway (tools/mock-gw).
//  ob-mock-gw  FAQAT TEST: mock gateway'ni alohida jarayon sifatida ishga tushirish.
//  ObMac       faqat macOS: App Attest, Secure Enclave, IOKit inventar, sysctl posture, menyu satri, NWListener, Keychain.
//  ObOvozApp   faqat macOS: ilova kirish nuqtasi (Xcode/xcodegen loyihasi .app ni shu manbadan quradi, project.yml).
//
// Hajm: macOS'da swift-crypto UMUMAN yuklanmaydi (CryptoKit tizimda); Linux testlari uchun swift-crypto.
import PackageDescription

var dependencies: [Package.Dependency] = []
var coreDependencies: [Target.Dependency] = []
#if os(Linux)
dependencies.append(.package(url: "https://github.com/apple/swift-crypto.git", "3.0.0" ..< "4.0.0"))
coreDependencies.append(.product(name: "Crypto", package: "swift-crypto"))
#endif

var products: [Product] = [
    .library(name: "ObCore", targets: ["ObCore"]),
    .executable(name: "ob-mock-gw", targets: ["ob-mock-gw"]),
]

var targets: [Target] = [
    .target(name: "ObCore", dependencies: coreDependencies, path: "Sources/ObCore",
            swiftSettings: [.swiftLanguageMode(.v6)]),
    .target(name: "ObTestKit", dependencies: ["ObCore"] + coreDependencies, path: "tools/mock-gw/Sources/ObTestKit",
            swiftSettings: [.swiftLanguageMode(.v6)]),
    .executableTarget(name: "ob-mock-gw", dependencies: ["ObTestKit", "ObCore"], path: "tools/mock-gw/Sources/ob-mock-gw",
                      swiftSettings: [.swiftLanguageMode(.v6)]),
    .testTarget(name: "ObCoreTests", dependencies: ["ObCore", "ObTestKit"] + coreDependencies, path: "Tests/ObCoreTests",
                swiftSettings: [.swiftLanguageMode(.v6)]),
]

#if os(macOS)
// Mac'ga xos qism. Bu yerda (Windows/Linux) kompilyatsiya qilinmaydi; egasining Apple Silicon Mac'ida Xcode bilan.
// Swift 5 til rejimi: qat'iy Sendable tekshiruvi Apple ramkalari (AppKit, Network) bilan Linux'da sinab bo'lmaydi.
products.append(.library(name: "ObMac", targets: ["ObMac"]))
targets.append(.target(name: "ObMac", dependencies: ["ObCore"], path: "Sources/ObMac",
                       swiftSettings: [.swiftLanguageMode(.v5)],
                       linkerSettings: [.linkedFramework("IOKit"), .linkedFramework("DeviceCheck"),
                                        .linkedFramework("ServiceManagement"), .linkedFramework("Network"),
                                        .linkedFramework("Security"), .linkedFramework("SystemConfiguration"),
                                        .linkedFramework("AppKit")]))
targets.append(.executableTarget(name: "ObOvozApp", dependencies: ["ObMac", "ObCore"], path: "Sources/ObOvozApp",
                                 swiftSettings: [.swiftLanguageMode(.v5)]))
#endif

let package = Package(
    name: "ObOvoz",
    platforms: [.macOS(.v14)],
    products: products,
    dependencies: dependencies,
    targets: targets
)
