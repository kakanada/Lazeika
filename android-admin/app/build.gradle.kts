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
        versionCode = 10
        versionName = "0.10"
    }
    // Отдельной release-подписи у проекта нет. Выпускаем release-вариант
    // (debuggable=false) тем же отладочным ключом, которым уже установлено
    // приложение: так обновление ставится поверх без удаления и без потери
    // данных, а Android и Play Protect не считают сборку отладочной.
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
