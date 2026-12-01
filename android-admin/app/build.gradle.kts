plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ru.lazeyka.admin"
    compileSdk = 34
    defaultConfig {
        applicationId = "ru.lazeyka.admin"
        minSdk = 29
        targetSdk = 33
        versionCode = 14
        versionName = "0.14"
    }
    // РЎРІРѕР№ release-РєР»СЋС‡. РћС‚Р»Р°РґРѕС‡РЅС‹Р№ РєР»СЋС‡ Android (CN=Android Debug) РїСѓР±Р»РёС‡РЅРѕ
    // РёР·РІРµСЃС‚РµРЅ: Р»СЋР±РѕР№ РјРѕР¶РµС‚ РїРѕРґРїРёСЃР°С‚СЊ РёРј С‡С‚Рѕ СѓРіРѕРґРЅРѕ, РїРѕСЌС‚РѕРјСѓ Play Protect
    // СЃС‡РёС‚Р°РµС‚ С‚Р°РєРёРµ СЃР±РѕСЂРєРё РїРѕРґРѕР·СЂРёС‚РµР»СЊРЅС‹РјРё Рё Р±Р»РѕРєРёСЂСѓРµС‚ СѓСЃС‚Р°РЅРѕРІРєСѓ. РљР»СЋС‡ Р»РµР¶РёС‚
    // РІ secrets/ (РєР°С‚Р°Р»РѕРі РЅРµ РєРѕРјРјРёС‚РёС‚СЃСЏ), РїР°СЂР°РјРµС‚СЂС‹ РјРѕР¶РЅРѕ РїРµСЂРµРѕРїСЂРµРґРµР»РёС‚СЊ
    // С‡РµСЂРµР· РїРµСЂРµРјРµРЅРЅС‹Рµ РѕРєСЂСѓР¶РµРЅРёСЏ LAZEYKA_KEYSTORE / _PASS / _ALIAS.
    signingConfigs {
        create("release") {
            val ks = System.getenv("LAZEYKA_KEYSTORE")
                ?: File(System.getProperty("user.home"), "lazeyka-release.keystore").absolutePath
            storeFile = File(ks)
            storePassword = System.getenv("LAZEYKA_KEYSTORE_PASS") ?: "LazeykaRelease2026!"
            keyAlias = System.getenv("LAZEYKA_KEY_ALIAS") ?: "lazeyka"
            keyPassword = System.getenv("LAZEYKA_KEY_PASS") ?: "LazeykaRelease2026!"
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }
    buildFeatures { buildConfig = true; viewBinding = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.drawerlayout:drawerlayout:1.2.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.security:security-crypto:1.1.0-alpha06")
    implementation("com.google.zxing:core:3.4.1")
}
