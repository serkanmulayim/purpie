// Purpie app module.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "app.purpie"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }

    defaultConfig {
        applicationId = "app.purpie"
        minSdk = 31
        targetSdk = 37
        // Set by the release workflow (PURPIE_VERSION_CODE, PURPIE_VERSION_NAME); local builds keep these.
        versionCode = System.getenv("PURPIE_VERSION_CODE")?.toIntOrNull() ?: 1
        versionName = System.getenv("PURPIE_VERSION_NAME") ?: "dev"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // End-to-end tests (src/androidTest): every test starts from an app without data.
        testInstrumentationRunnerArguments["clearPackageData"] = "true"
    }

    // Release signing: the key comes only from the environment (the release workflow's secrets), never the repo.
    val releaseKeystore = System.getenv("PURPIE_KEYSTORE_PATH")
    signingConfigs {
        if (releaseKeystore != null) {
            create("release") {
                storeFile = file(releaseKeystore)
                storePassword = System.getenv("PURPIE_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("PURPIE_KEY_ALIAS")
                keyPassword = System.getenv("PURPIE_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            if (releaseKeystore != null) signingConfig = signingConfigs.getByName("release")
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    testOptions {
        unitTests.isReturnDefaultValues = true
        execution = "ANDROIDX_TEST_ORCHESTRATOR" // each end-to-end test in its own process, data cleared before it
    }
    // Sealish's test vectors, one copy for both apps (shared/test-vectors).
    sourceSets["test"].resources.directories.add(rootProject.file("../shared/test-vectors").path)
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.datastore.preferences)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons)
    implementation(libs.androidx.emoji.picker) // emoji panel in the message bar
    implementation(libs.okhttp)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.markdown.m3)
    implementation(libs.bouncycastle) // ML-KEM-1024 and ML-DSA-87 (post-quantum pairing); Android has no ML-KEM
    implementation(libs.code.scanner) // QR scan for pairing (Google Play services UI; no camera permission)
    debugImplementation(libs.compose.ui.tooling)
    testImplementation(libs.junit)
    testImplementation(libs.okhttp.mockwebserver)
    testImplementation(libs.kotlinx.coroutines.test)
    // End-to-end tests on an emulator against Sealish's echo gateway (scripts/e2e.sh).
    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.espresso.intents) // stands in for the file picker and viewer apps
    androidTestUtil(libs.androidx.test.orchestrator)
}
