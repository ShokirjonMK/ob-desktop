// FAQAT TEST: mock gateway'ni alohida jarayon sifatida ishga tushirish (qo'lda sinov / boshqa mijozlar uchun).
//   swift run ob-mock-gw [port]   ->  "MOCK READY <port> srv=<kid>:<pub> rel=<kid>:<pub>"
import Foundation
import ObTestKit

let port = UInt16(CommandLine.arguments.dropFirst().first ?? "0") ?? 0
let gw = try MockGateway(port: port)
let line = "MOCK READY \(gw.port) srv=\(gw.srvKid):\(gw.srvPublic) rel=\(gw.relKid):\(gw.relPublic)\n"
FileHandle.standardOutput.write(Data(line.utf8))
while true { Thread.sleep(forTimeInterval: 3600) }
