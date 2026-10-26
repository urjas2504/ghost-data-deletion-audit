import AppKit
import Vision
import ImageIO
import PDFKit
import Foundation
let root=URL(fileURLWithPath: CommandLine.arguments[1])
let out=URL(fileURLWithPath: CommandLine.arguments[2])
let fm=FileManager.default
var results=[String:String]()
func recognize(_ image: CGImage)->String {
 let request=VNRecognizeTextRequest(); request.recognitionLevel = .accurate; request.usesLanguageCorrection = false
 try? VNImageRequestHandler(cgImage:image).perform([request])
 return (request.results ?? []).compactMap{$0.topCandidates(1).first?.string}.joined(separator:"\n")
}
if let e=fm.enumerator(at:root,includingPropertiesForKeys:nil) {
 for case let u as URL in e {
  let ext=u.pathExtension.lowercased()
  if ext=="png" || ext=="jpg" || ext=="jpeg" {
   if let src=CGImageSourceCreateWithURL(u as CFURL,nil),let img=CGImageSourceCreateImageAtIndex(src,0,nil) {results[u.path]=recognize(img)}
  } else if ext=="pdf",let doc=PDFDocument(url:u) {
   var pages=[String]()
   for i in 0..<doc.pageCount {if let page=doc.page(at:i),let img=page.thumbnail(of:CGSize(width:1600,height:2100),for:.mediaBox).cgImage(forProposedRect:nil,context:nil,hints:nil){pages.append(recognize(img))}}
   results[u.path]=pages.joined(separator:"\n---PAGE---\n")
  }
 }
}
try fm.createDirectory(at:out.deletingLastPathComponent(),withIntermediateDirectories:true)
let data=try JSONSerialization.data(withJSONObject:results,options:[.sortedKeys,.prettyPrinted]); try data.write(to:out)
print("OCR completed for \(results.count) images/PDFs")
