package com.sanad.dns.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.LiveData
import androidx.lifecycle.MutableLiveData
import androidx.lifecycle.viewModelScope
import com.sanad.dns.SanadManager
import com.sanad.dns.SanadVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainViewModel(application: Application) : AndroidViewModel(application) {

    private val sanadManager = SanadManager.getInstance(application)
    private val _isEngineRunning = MutableLiveData(false)
    private val _vpnActive = MutableLiveData(false)
    private val _engineStats = MutableLiveData<SanadManager.EngineStats?>(null)
    private val _cacheStats = MutableLiveData<SanadManager.CacheStats?>(null)
    private val _snackbarMessage = MutableLiveData<String?>(null)
    private val _snackbarDuration = MutableLiveData<Int>(0)

    val isEngineRunning: LiveData<Boolean> = _isEngineRunning
    val vpnActive: LiveData<Boolean> = _vpnActive
    val engineStats: LiveData<SanadManager.EngineStats?> = _engineStats
    val cacheStats: LiveData<SanadManager.CacheStats?> = _cacheStats
    val snackbarMessage: LiveData<String?> = _snackbarMessage
    val snackbarDuration: LiveData<Int> = _snackbarDuration

    init {
        observeEngineState()
        refreshAllStats()
    }

    private fun observeEngineState() {
        viewModelScope.launch {
            sanadManager.addStatsListener(object : SanadManager.OnStatsListener {
                override fun onStatsUpdate(stats: SanadManager.EngineStats) {
                    _engineStats.postValue(stats)
                }

                override fun onCacheStatsUpdate(stats: SanadManager.CacheStats) {
                    _cacheStats.postValue(stats)
                }
            })
        }
    }

    fun refreshAllStats() {
        viewModelScope.launch {
            refreshEngineState()
            refreshStats()
        }
    }

    private fun refreshEngineState() {
        viewModelScope.launch {
            val running = sanadManager.isRunning()
            val vpn = withContext(Dispatchers.IO) { SanadVpnService.isVpnActive(getApplication()) }
            _isEngineRunning.postValue(running)
            _vpnActive.postValue(vpn)
        }
    }

    fun refreshStats() {
        viewModelScope.launch {
            val stats = withContext(Dispatchers.IO) { sanadManager.getStats() }
            val cacheStats = withContext(Dispatchers.IO) { sanadManager.getCacheStats() }
            _engineStats.postValue(stats)
            _cacheStats.postValue(cacheStats)
        }
    }

    fun startEngine() {
        viewModelScope.launch {
            val success = sanadManager.start()
            _isEngineRunning.postValue(success)
            _snackbarMessage.postValue(
                if (success) "SANAD-DNS started" else "Failed to start — check config"
            )
            _snackbarDuration.postValue(if (success) 2000 else 4000)
            if (success) {
                val vpn = withContext(Dispatchers.IO) { SanadVpnService.isVpnActive(getApplication()) }
                _vpnActive.postValue(vpn)
            }
        }
    }

    fun stopEngine() {
        viewModelScope.launch {
            sanadManager.stop()
            _isEngineRunning.postValue(false)
            _vpnActive.postValue(false)
            _snackbarMessage.postValue("SANAD-DNS stopped")
            _snackbarDuration.postValue(2000)
        }
    }

    fun toggleEngine() {
        if (_isEngineRunning.value == true) {
            stopEngine()
        } else {
            startEngine()
        }
    }

    fun toggleVpn() {
        viewModelScope.launch {
            val currentlyActive = _vpnActive.value == true
            if (currentlyActive) {
                SanadVpnService.stopVpn(getApplication())
                _snackbarMessage.postValue("VPN stopped")
                _snackbarDuration.postValue(2000)
            } else {
                SanadVpnService.startVpn(getApplication())
                _snackbarMessage.postValue("VPN started")
                _snackbarDuration.postValue(2000)
            }
            val newState = withContext(Dispatchers.IO) { SanadVpnService.isVpnActive(getApplication()) }
            _vpnActive.postValue(newState)
        }
    }

    fun showSnackbar(message: String, duration: Int = 2000) {
        _snackbarMessage.postValue(message)
        _snackbarDuration.postValue(duration)
    }

    fun dismissSnackbar() {
        _snackbarMessage.postValue(null)
    }

    override fun onCleared() {
        super.onCleared()
        sanadManager.removeStatsListener(object : SanadManager.OnStatsListener {
            override fun onStatsUpdate(stats: SanadManager.EngineStats) {}
            override fun onCacheStatsUpdate(stats: SanadManager.CacheStats) {}
        })
    }
}