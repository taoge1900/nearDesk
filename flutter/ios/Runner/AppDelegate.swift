import UIKit
import Flutter

@main
@objc class AppDelegate: FlutterAppDelegate {
  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)
    if let controller = window?.rootViewController as? FlutterViewController {
      SavedConnections.register(controller.binaryMessenger)
    }
    retain_neardesk_bridge()
    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }
}
