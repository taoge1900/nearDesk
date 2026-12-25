#import "GeneratedPluginRegistrant.h"

#import "../../macos/Runner/bridge_generated.h"

// Dart resolves these entry points by name. Keep the generated symbol
// references alive under Release dead stripping without calling into a session.
static inline void retain_neardesk_bridge(void) {
    volatile int64_t symbols = dummy_method_to_enforce_bundling()
        ^ (intptr_t)init_frb_dart_api_dl ^ (intptr_t)session_get_rgba;
    (void)symbols;
}
