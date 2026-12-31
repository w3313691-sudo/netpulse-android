package com.netpulse.debug

import android.app.Application
import com.netpulse.debug.data.CaptureRepository
import com.netpulse.debug.diagnostics.WebSocketClientManager

class NetPulseApp : Application() {

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    companion object {
        lateinit var instance: NetPulseApp
            private set

        val repository: CaptureRepository by lazy { CaptureRepository() }
        val webSocketManager: WebSocketClientManager by lazy { WebSocketClientManager() }
    }
}
