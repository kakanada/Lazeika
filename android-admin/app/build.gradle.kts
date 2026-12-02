import java.util.Properties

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
        versionCode = 21
        versionName = "0.21"
    }

    // Подпись — свой release-ключ CN=Lazeyka. Публичный отладочный ключ
    // (CN=Android Debug) в RELEASE-сборке (debuggable=false) — несогласованность,
    // типичный признак перепакованного APK, за который цепляется Play Protect.
    // Обновление поверх старых версий (0.5–0.18, подписаны debug-ключом)
    // обеспечивает SigningCertificateLineage: сам APK подписывается с lineage
    // отдельным шагом (apksigner sign --next-signer … --lineage secrets\lineage.bin),
    // иначе Android отказал бы в установке.
    //
    // Ключ и пароли — только в secrets\ (каталог не коммитится) или в
    // переменных окружения LAZEYKA_KEYSTORE / _PASS / _ALIAS. В репозитории
    // паролей нет: без них release собирается неподписанным, а подпись
    // ставится тем же apksigner с lineage.
    val signProps = Properties().apply {
        val f = rootProject.file("../secrets/signing.properties")
        if (f.exists()) f.inputStream().use { load(it) }
    }
    fun signOption(env: String, prop: String, def: String?): String? =
        System.getenv(env) ?: signProps.getProperty(prop) ?: def

    val keystorePath = signOption("LAZEYKA_KEYSTORE", "keystore", null)
    val keystorePass = signOption("LAZEYKA_KEYSTORE_PASS", "storePassword", null)
    if (keystorePath != null && keystorePass != null) {
        signingConfigs {
            create("release") {
                storeFile = File(keystorePath)
                storePassword = keystorePass
                keyAlias = signOption("LAZEYKA_KEY_ALIAS", "keyAlias", "lazeyka")
                keyPassword = signOption("LAZEYKA_KEY_PASS", "keyPassword", keystorePass)
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfigs.findByName("release")?.let { signingConfig = it }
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
