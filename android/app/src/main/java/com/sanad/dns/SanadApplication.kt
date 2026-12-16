package com.sanad.dns

import android.app.Application
import android.content.Context
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import timber.log.Timber

class SanadApplication : Application() {

    override fun onCreate() {
        super.onCreate()

        // Wire the singleton getInstance() promises: it throws
        // IllegalStateException when INSTANCE was never set, and nothing
        // called initialize() before, so any future caller would crash.
        initialize(this)

        // Initialize Timber for logging
        if (BuildConfig.DEBUG) {
            Timber.plant(Timber.DebugTree())
        }

        Log.i("SanadApplication", "SANAD-DNS Application initialized")

        // Do NOT auto-start the DNS engine on app startup.
        // The native engine requires a valid config file which doesn't exist
        // on first launch, causing initEngine to return 0 and potentially crash.
        // The user can start it manually from MainActivity.
    }

    companion object {
        private const val TAG = "SanadApplication"

        @Volatile
        private var INSTANCE: SanadApplication? = null

        fun getInstance(): SanadApplication = INSTANCE ?: throw IllegalStateException("Application not initialized")

        fun initialize(instance: SanadApplication) {
            INSTANCE = instance
        }
    }
}
