package com.sanad.dns

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.lifecycle.viewmodel.compose.viewModel
import com.sanad.dns.ui.screen.MainScreen
import com.sanad.dns.ui.theme.SanadTheme
import com.sanad.dns.ui.theme.enableEdgeToEdge
import com.sanad.dns.ui.viewmodel.MainViewModel

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(this)
        setContent {
            SanadTheme {
                MainScreen(activity = this, viewModel = viewModel)
            }
        }
    }
}