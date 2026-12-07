import AVFoundation
import SwiftUI

/// Full-screen camera that reads one QR code (the pairing code from `hermes sealish pair`).
struct QRScannerView: View {
    let onCode: (String) -> Void // a QR was read
    let onCancel: () -> Void // closed without a code
    @State private var denied = false // no camera, or no permission

    var body: some View {
        ZStack(alignment: .top) {
            Color.black.ignoresSafeArea()
            if denied {
                Text("The camera is not available. Allow it in Settings → Purpie → Camera, or paste the pairing text instead.")
                    .foregroundStyle(.white).multilineTextAlignment(.center).padding(32).frame(maxHeight: .infinity)
            } else if TestHooks.scannedCode == nil { // UI tests read their code without the camera
                CameraPreview(onCode: onCode, onUnavailable: { denied = true }).ignoresSafeArea()
                    .accessibilityIdentifier("camera")
                RoundedRectangle(cornerRadius: 24).strokeBorder(.white.opacity(0.8), lineWidth: 3).frame(width: 260, height: 260)
                    .frame(maxHeight: .infinity)
            }
            HStack {
                Text("Scan the pairing QR").font(.headline)
                Spacer()
                Button("Cancel", action: onCancel)
            }
            .foregroundStyle(.white).padding()
            .background(.black.opacity(0.4))
        }
        .task {
            if let code = TestHooks.scannedCode { onCode(code) } // UI tests: the code the camera would read
        }
    }
}

/// The camera feed with a QR reader.
private struct CameraPreview: UIViewControllerRepresentable {
    let onCode: (String) -> Void // a QR was read
    let onUnavailable: () -> Void // no camera, or no permission

    func makeUIViewController(context: Context) -> ScannerController {
        let c = ScannerController()
        c.onCode = onCode
        c.onUnavailable = onUnavailable
        return c
    }

    func updateUIViewController(_ controller: ScannerController, context: Context) {}
}

/// Runs the capture session and reports the first QR code.
final class ScannerController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: (String) -> Void = { _ in } // a QR was read
    var onUnavailable: () -> Void = {} // no camera, or no permission
    private let session = AVCaptureSession() // camera input → QR output
    private var preview: AVCaptureVideoPreviewLayer? // what the camera sees
    private var done = false // a code was reported already

    /// Ask for the camera, then start it.
    override func viewDidLoad() {
        super.viewDidLoad()
        AVCaptureDevice.requestAccess(for: .video) { granted in
            DispatchQueue.main.async { granted ? self.setUp() : self.onUnavailable() }
        }
    }

    /// Connect the back camera to a QR reader and show its picture.
    private func setUp() {
        guard let camera = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: camera),
              session.canAddInput(input) else { onUnavailable(); return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { onUnavailable(); return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        layer.frame = view.bounds
        view.layer.addSublayer(layer)
        preview = layer
        DispatchQueue.global(qos: .userInitiated).async { self.session.startRunning() }
    }

    /// Keep the picture filling the view (rotation, iPad split view).
    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
        if let connection = preview?.connection, let scene = view.window?.windowScene {
            let angle: CGFloat = switch scene.interfaceOrientation {
            case .landscapeLeft: 180
            case .landscapeRight: 0
            case .portraitUpsideDown: 270
            default: 90
            }
            if connection.isVideoRotationAngleSupported(angle) { connection.videoRotationAngle = angle }
        }
    }

    /// Stop the camera when closed.
    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        session.stopRunning()
    }

    /// A QR code came into view.
    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !done, let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
        done = true
        session.stopRunning()
        onCode(text)
    }
}
