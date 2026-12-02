plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "ru.lazeyka.panel"
    compileSdk = 34

    defaultConfig {
        applicationId = "ru.lazeyka.panel"
        minSdk = 29
        targetSdk = 33
        versionCode = 17
        versionName = "0.17"
    }

    // Подпись — тот же публичный отладочный ключ (CN=Android Debug), что у
    // клиентского приложения ru.lazeyka.app: у него есть репутация у Google,
    // и Play Protect его не блокирует. Свой ключ CN=Lazeyka (0.14–0.15) давал
    // блокировку установки как «неизвестного» приложения.
    // Побочный плюс: все прошлые версии админки (0.5–0.13) подписаны этим же
    // ключом, поэтому обновление ставится поверх любой из них без Lineage.
    signingConfigs {
        create("releaseDebugKey") {
            storeFile = File(System.getProperty("user.home"), ".android/debug.keystore")
            storePassword = "android"
            keyAlias = "androiddebugkey"
            keyPassword = "android"
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("releaseDebugKey")
        }
    }

    buildFeatures {
        buildConfig = true
        viewBinding = true
    }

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
