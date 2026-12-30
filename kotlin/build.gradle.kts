plugins {
    kotlin("jvm") version "2.4.21"
}

group = "io.github.nathan1313"
version = "1.0.0"

repositories {
    mavenCentral()
}

dependencies {
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20260814")
}

kotlin {
    jvmToolchain(21)
}

tasks.test {
    useJUnit()
    testLogging {
        events("passed", "skipped", "failed")
    }
}
