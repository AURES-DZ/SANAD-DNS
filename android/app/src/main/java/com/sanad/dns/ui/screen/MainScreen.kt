package com.sanad.dns.ui.screen

import android.app.Activity
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.FamilySafety
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.ListAlt
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Rule
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.VpnLock
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationSuiteScaffold
import androidx.compose.material3.NavigationSuiteScaffoldDefaults
import androidx.compose.material3.rememberNavigationSuiteScaffoldState
import androidx.compose.material3.PullToRefreshBox
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewmodel.compose.viewModel
import com.sanad.dns.AboutActivity
import com.sanad.dns.R
import com.sanad.dns.SanadVpnService
import com.sanad.dns.ui.components.SanadActionButton
import com.sanad.dns.ui.components.SanadCard
import com.sanad.dns.ui.components.SanadDivider
import com.sanad.dns.ui.components.SanadEmptyState
import com.sanad.dns.ui.components.SanadFloatingActionButton
import com.sanad.dns.ui.components.SanadSnackbarHost
import com.sanad.dns.ui.components.SanadStatCard
import com.sanad.dns.ui.components.SanadStatusChip
import com.sanad.dns.ui.components.SanadTopAppBar
import com.sanad.dns.ui.theme.SanadTheme
import com.sanad.dns.ui.theme.enableEdgeToEdge
import com.sanad.dns.ui.viewmodel.MainViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.runtime.rememberCoroutineScope

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    activity: Activity,
    viewModel: MainViewModel = viewModel()
) {
    enableEdgeToEdge(activity)

    val snackbarHostState = remember { androidx.compose.material3.SnackbarHostState() }
    val scope = rememberCoroutineScope()

    val isEngineRunning by viewModel.isEngineRunning.observeAsState(initial = false)
    val vpnActive by viewModel.vpnActive.observeAsState(initial = false)
    val engineStats by viewModel.engineStats.observeAsState(initial = null)
    val cacheStats by viewModel.cacheStats.observeAsState(initial = null)
    val snackbarMessage by viewModel.snackbarMessage.observeAsState(initial = null)
    val snackbarDuration by viewModel.snackbarDuration.observeAsState(initial = 0)

    // Navigation state
    val navSuiteScaffoldState = rememberNavigationSuiteScaffoldState()
    val currentDestination = remember { mutableStateOf(MainDestinations.Dashboard) }

    // Show snackbar when message changes
    androidx.compose.runtime.LaunchedEffect(snackbarMessage) {
        snackbarMessage?.let { msg ->
            scope.launch { snackbarHostState.showSnackbar(msg, duration = snackbarDuration.toLong()) }
            viewModel.dismissSnackbar()
        }
    }

    SanadTheme {
        NavigationSuiteScaffold(
            scaffoldState = navSuiteScaffoldState,
            itemDestinations = MainDestinations.all,
            windowInsets = androidx.compose.material3.NavigationSuiteScaffoldDefaults.windowInsets(),
            navigationBar = {
                NavigationBar(
                    modifier = Modifier.fillMaxWidth(),
                    containerColor = MaterialTheme.colorScheme.surfaceContainer
                ) {
                    MainDestinations.all.forEach { destination ->
                        NavigationBarItem(
                            selected = currentDestination.value == destination,
                            onClick = {
                                currentDestination.value = destination
                                navSuiteScaffoldState.close()
                            },
                            icon = { Icon(imageVector = destination.icon, contentDescription = null) },
                            label = { Text(text = destination.label) },
                            alwaysShowLabel = true
                        )
                    }
                }
            },
            content = { innerPadding ->
                when (currentDestination.value) {
                    MainDestinations.Dashboard -> DashboardScreen(
                        activity = activity,
                        viewModel = viewModel,
                        innerPadding = innerPadding,
                        isEngineRunning = isEngineRunning,
                        vpnActive = vpnActive,
                        engineStats = engineStats,
                        cacheStats = cacheStats
                    )
                    MainDestinations.QueryLog -> QueryLogScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onNavigateBack = { currentDestination.value = MainDestinations.Dashboard }
                    )
                    MainDestinations.FilterLists -> {
                        activity.startActivity(Intent(activity, com.sanad.dns.FilterListsActivity::class.java))
                        // Navigate back to dashboard after starting activity
                        androidx.compose.runtime.SideEffect { currentDestination.value = MainDestinations.Dashboard }
                    }
                    MainDestinations.CustomRules -> {
                        activity.startActivity(Intent(activity, com.sanad.dns.CustomRulesActivity::class.java))
                        androidx.compose.runtime.SideEffect { currentDestination.value = MainDestinations.Dashboard }
                    }
                    MainDestinations.DnsSettings -> SettingsScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onNavigateBack = { currentDestination.value = MainDestinations.Dashboard }
                    )
                    MainDestinations.ParentalControl -> ParentalControlScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onNavigateBack = { currentDestination.value = MainDestinations.Dashboard }
                    )
                    MainDestinations.Settings -> SettingsScreen(
                        activity = activity,
                        viewModel = viewModel,
                        onNavigateBack = { currentDestination.value = MainDestinations.Dashboard }
                    )
                }
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(
    activity: Activity,
    viewModel: MainViewModel,
    innerPadding: androidx.compose.ui.window.WindowInsets,
    isEngineRunning: Boolean,
    vpnActive: Boolean,
    engineStats: com.sanad.dns.SanadManager.EngineStats?,
    cacheStats: com.sanad.dns.SanadManager.CacheStats?
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(innerPadding)
            .background(MaterialTheme.colorScheme.background)
    ) {
        androidx.compose.foundation.layout.Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            // Status Card
            SanadCard(modifier = Modifier.fillMaxWidth()) {
                androidx.compose.foundation.layout.Column(
                    modifier = Modifier.padding(16.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = stringResource(R.string.status),
                            style = MaterialTheme.typography.titleMedium
                        )
                        SanadStatusChip(
                            text = if (isEngineRunning) stringResource(R.string.status_running) else stringResource(R.string.status_stopped),
                            color = if (isEngineRunning) MaterialTheme.colorScheme.success else MaterialTheme.colorScheme.error
                        )
                    }

                    SanadDivider()

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        androidx.compose.material3.Button(
                            onClick = { viewModel.toggleEngine() },
                            modifier = Modifier.weight(1f, fill = true),
                            colors = androidx.compose.material3.ButtonDefaults.buttonColors(
                                containerColor = if (isEngineRunning) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.primaryContainer,
                                contentColor = if (isEngineRunning) MaterialTheme.colorScheme.onErrorContainer else MaterialTheme.colorScheme.onPrimaryContainer
                            )
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (isEngineRunning) androidx.compose.material.icons.filled.Stop else androidx.compose.material.icons.filled.PlayArrow,
                                    contentDescription = null,
                                    modifier = Modifier.size(20.dp)
                                )
                                androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = if (isEngineRunning) stringResource(R.string.stop) else stringResource(R.string.start),
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                        }

                        androidx.compose.material3.OutlinedButton(
                            onClick = { viewModel.toggleVpn() },
                            modifier = Modifier.weight(1f, fill = true),
                            shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(
                                    imageVector = if (vpnActive) androidx.compose.material.icons.filled.VpnLock else androidx.compose.material.icons.filled.VpnKey,
                                    contentDescription = null,
                                    modifier = Modifier.size(20.dp)
                                )
                                androidx.compose.foundation.layout.Spacer(modifier = Modifier.width(8.dp))
                                Text(
                                    text = if (vpnActive) stringResource(R.string.vpn_stop) else stringResource(R.string.vpn_start),
                                    style = MaterialTheme.typography.labelLarge
                                )
                            }
                        }
                    }
                }
            }

            // Statistics Section
            androidx.compose.foundation.layout.Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = stringResource(R.string.statistics),
                        style = MaterialTheme.typography.titleLarge
                    )
                }

                // Stats Grid - 2x2
                androidx.compose.foundation.layout.Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SanadStatCard(
                        title = stringResource(R.string.queries_total),
                        value = formatNumber(engineStats?.totalQueries ?: 0),
                        icon = androidx.compose.material.icons.filled.Dns
                    )
                    SanadStatCard(
                        title = stringResource(R.string.queries_blocked),
                        value = formatNumber(engineStats?.blocked ?: 0),
                        valueColor = MaterialTheme.colorScheme.error,
                        icon = androidx.compose.material.icons.filled.Block
                    )
                }

                androidx.compose.foundation.layout.Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SanadStatCard(
                        title = stringResource(R.string.queries_allowed),
                        value = formatNumber(engineStats?.allowed ?: 0),
                        valueColor = MaterialTheme.colorScheme.success,
                        icon = androidx.compose.material.icons.filled.CheckCircle
                    )
                    SanadStatCard(
                        title = stringResource(R.string.cache_hit_rate),
                        value = String.format("%.1f%%", (cacheStats?.hitRate ?: 0.0) * 100),
                        icon = androidx.compose.material.icons.filled.Storage
                    )
                }
            }
        }
    }
}

private fun formatNumber(num: Long): String {
    return when {
        num >= 1_000_000 -> String.format("%.1fM", num / 1_000_000.0)
        num >= 1_000 -> String.format("%.1fK", num / 1_000.0)
        else -> num.toString()
    }
}

sealed class MainDestinations(val label: String, val icon: ImageVector) {
    object Dashboard : MainDestinations("Dashboard", androidx.compose.material.icons.filled.Home)
    object QueryLog : MainDestinations("Query Log", androidx.compose.material.icons.filled.ListAlt)
    object FilterLists : MainDestinations("Filter Lists", androidx.compose.material.icons.filled.FilterList)
    object CustomRules : MainDestinations("Custom Rules", androidx.compose.material.icons.filled.Rule)
    object DnsSettings : MainDestinations("DNS Settings", androidx.compose.material.icons.filled.Dns)
    object ParentalControl : MainDestinations("Parental Control", androidx.compose.material.icons.filled.FamilySafety)
    object Settings : MainDestinations("Settings", androidx.compose.material.icons.filled.Settings)

    companion object {
        val all = listOf(
            Dashboard, QueryLog, FilterLists, CustomRules, DnsSettings, ParentalControl, Settings
        )
    }
}