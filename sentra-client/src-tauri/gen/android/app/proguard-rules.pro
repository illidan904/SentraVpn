# Sentra Connect Android ProGuard / R8 Keep Rules
# Preserve all classes, methods, and annotations invoked via JNI, Tauri v2 reflection,
# Android VpnService lifecycle, or optional libbox dynamic reflection.

# Preserve SentraVpnService and its JNI native methods (libsentra_connect_lib.so -> android_tun_spawn.rs)
-keep class com.sentra.connect.SentraVpnService {
    *;
}
-keep class com.sentra.connect.SentraVpnService$* {
    *;
}

# Preserve SentraVpnPlugin, @Command / @ActivityCallback methods, and Companion callbacks
-keep class com.sentra.connect.SentraVpnPlugin {
    *;
}
-keep class com.sentra.connect.SentraVpnPlugin$* {
    *;
}

# Preserve all Tauri v2 @InvokeArg argument classes & plugin annotations
-keep @app.tauri.annotation.TauriPlugin class * {
    *;
}
-keep @app.tauri.annotation.InvokeArg class * {
    *;
}
-keepclassmembers class * {
    @app.tauri.annotation.Command <methods>;
    @app.tauri.annotation.ActivityCallback <methods>;
}

# Preserve MainActivity (TauriActivity JNI bridge) and supporting native utilities
-keep class com.sentra.connect.MainActivity {
    *;
}
-keep class com.sentra.connect.SentraDeviceIdentity {
    *;
}
-keep class com.sentra.connect.SentraErrorReporter {
    *;
}
-keep class com.sentra.connect.ApiEndpointResolver {
    *;
}

# Preserve Tauri Android runtime & optional dynamic libbox reflection bindings
-keep class app.tauri.** {
    *;
}
-keep class io.nekohasekai.libbox.** {
    *;
}
-dontwarn io.nekohasekai.libbox.**