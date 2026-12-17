package com.sanad.dns.ui.screen

import android.app.Activity
import android.content.Intent
import android.net.Uri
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
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Divider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationSuiteScaffold
import androidx.compose.material3.NavigationSuiteScaffoldDefaults
import androidx.compose.material3.NavigationSuiteScaffoldScope
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Switch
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.viewmodel.compose.viewModel
import com.sanad.dns.AboutActivity
import com.sanad.dns.R
import com.sanad.dns.SanadManager
import com.sanad.dns.ui.components.SanadCard
import com.sanad.dns.ui.components.SanadDivider
import com.sanad.dns.ui.components.SanadEmptyState
import com.sanad.dns.ui.components.SanadSnackbarHost
import com.sanad.dns.ui.components.SanadTopAppBar
import com.sanad.dns.ui.theme.SanadTheme
import com.sanad.dns.ui.theme.enableEdgeToEdge
import com.sanad.dns.ui.viewmodel.MainViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    activity: Activity,
    viewModel: MainViewModel = viewModel(),
    onNavigateBack: () -> Unit
) {
    enableEdgeToEdge(activity)
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    // Settings state
    val autoStart by remember { mutableStateOf(true) }
    val foregroundService by remember { mutableStateOf(true) }
    val logLevel by remember { mutableStateOf("info") }
    val dnssecEnabled by remember { mutableStateOf(true) }
    val dnssecMode by remember { mutableStateOf("strict") }
    val prefetchEnabled by remember { mutableStateOf(true) }
    val cacheMaxEntries by remember { mutableStateOf(10000) }
    val cacheTtlMin by remember { mutableStateOf(60) }
    val cacheTtlMax by remember { mutableStateOf(86400) }
    val upstreamDns1 by remember { mutableStateOf("https://dns.adguard.com/dns-query") }
    val upstreamDns2 by remember { mutableStateOf("https://dns.adguard.com/dns-query") }
    val bootstrapDns by remember { mutableStateOf("9.9.9.9,1.1.1.1") }
    val enableUdp by remember { mutableStateOf(true) }
    val enableTcp by remember { mutableStateOf(true) }
    val enableDoH by remember { mutableStateOf(true) }
    val enableDoT by remember { mutableStateOf(true) }
    val enableDoQ by remember { mutableStateOf(true) }

    // Parental control settings
    val parentalEnabled by remember { mutableStateOf(false) }
    val safeSearchEnforced by remember { mutableStateOf(true) }
    val parentalLevel by remember { mutableStateOf("moderate") }
    val blockSocialMedia by remember { mutableStateOf(false) }
    val blockGaming by remember { mutableStateOf(false) }
    val blockStreaming by remember { mutableStateOf(false) }
    val blockGambling by remember { mutableStateOf(true) }
    val blockAdult by remember { mutableStateOf(true) }

    SanadTheme {
        Scaffold(
            topBar = {
                SanadTopAppBar(
                    title = stringResource(R.string.settings),
                    navigationIcon = {
                        IconButton(onClick = onNavigateBack) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.ArrowBack,
                                contentDescription = stringResource(R.string.cancel)
                            )
                        }
                    },
                    actions = {
                        IconButton(onClick = {
                            activity.startActivity(Intent(activity, AboutActivity::class.java))
                        }) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.Info,
                                contentDescription = stringResource(R.string.about)
                            )
                        }
                    }
                )
            },
            snackbarHost = { SanadSnackbarHost() },
            content = { paddingValues ->
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(paddingValues)
                        .background(MaterialTheme.colorScheme.background)
                ) {
                    LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        // General Settings
                        item {
                            SettingsSection(title = stringResource(R.string.general_settings)) {
                                SettingsRow(
                                    title = stringResource(R.string.auto_start),
                                    subtitle = stringResource(R.string.auto_start_summary),
                                    trailing = {
                                        Switch(
                                            checked = autoStart,
                                            onCheckedChange = { autoStart = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = stringResource(R.string.foreground_service),
                                    subtitle = stringResource(R.string.foreground_service_summary),
                                    trailing = {
                                        Switch(
                                            checked = foregroundService,
                                            onCheckedChange = { foregroundService = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = stringResource(R.string.log_level),
                                    subtitle = "Current: $logLevel",
                                    trailing = {
                                        androidx.compose.material3.Menu(
                                            onClick = { /* Show dropdown */ },
                                            content = { Text(text = logLevel) }
                                        )
                                    }
                                )
                            }
                        }

                        // DNS Settings
                        item {
                            SettingsSection(title = stringResource(R.string.upstream_servers)) {
                                SettingsTextField(
                                    title = "Upstream DNS 1",
                                    subtitle = stringResource(R.string.upstream_servers),
                                    value = upstreamDns1,
                                    onValueChange = { upstreamDns1 = it }
                                )
                                SanadDivider()
                                SettingsTextField(
                                    title = "Upstream DNS 2",
                                    subtitle = "Secondary upstream DNS server",
                                    value = upstreamDns2,
                                    onValueChange = { upstreamDns2 = it }
                                )
                                SanadDivider()
                                SettingsTextField(
                                    title = stringResource(R.string.bootstrap_dns),
                                    subtitle = "Bootstrap DNS for resolving DoH/DoT hostnames",
                                    value = bootstrapDns,
                                    onValueChange = { bootstrapDns = it }
                                )
                            }
                        }

                        // DNSSEC
                        item {
                            SettingsSection(title = stringResource(R.string.dnssec_validation)) {
                                SettingsRow(
                                    title = stringResource(R.string.dnssec_validation),
                                    subtitle = stringResource(R.string.dnssec_validation_summary),
                                    trailing = {
                                        Switch(
                                            checked = dnssecEnabled,
                                            onCheckedChange = { dnssecEnabled = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "DNSSEC Mode",
                                    subtitle = "Validation strictness: $dnssecMode",
                                    trailing = {
                                        androidx.compose.material3.Menu(
                                            onClick = { /* Show dropdown */ },
                                            content = { Text(text = dnssecMode) }
                                        )
                                    }
                                )
                            }
                        }

                        // Cache Settings
                        item {
                            SettingsSection(title = stringResource(R.string.cache_size)) {
                                SettingsTextField(
                                    title = "Max Cache Entries",
                                    subtitle = "Maximum number of DNS entries to cache",
                                    value = cacheMaxEntries.toString(),
                                    onValueChange = { cacheMaxEntries = it.toIntOrNull() ?: 10000 },
                                    keyboardOptions = androidx.compose.ui.text.input.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Number)
                                )
                                SanadDivider()
                                SettingsTextField(
                                    title = stringResource(R.string.cache_ttl_min),
                                    subtitle = "Minimum TTL override (seconds)",
                                    value = cacheTtlMin.toString(),
                                    onValueChange = { cacheTtlMin = it.toIntOrNull() ?: 60 },
                                    keyboardOptions = androidx.compose.ui.text.input.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Number)
                                )
                                SanadDivider()
                                SettingsTextField(
                                    title = stringResource(R.string.cache_ttl_max),
                                    subtitle = "Maximum TTL override (seconds)",
                                    value = cacheTtlMax.toString(),
                                    onValueChange = { cacheTtlMax = it.toIntOrNull() ?: 86400 },
                                    keyboardOptions = androidx.compose.ui.text.input.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Number)
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = stringResource(R.string.prefetch_enabled),
                                    subtitle = stringResource(R.string.prefetch_enabled_summary),
                                    trailing = {
                                        Switch(
                                            checked = prefetchEnabled,
                                            onCheckedChange = { prefetchEnabled = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                            }
                        }

                        // Protocols
                        item {
                            SettingsSection(title = "Protocols") {
                                SettingsRow(
                                    title = "UDP",
                                    subtitle = "Standard DNS over UDP",
                                    trailing = {
                                        Switch(
                                            checked = enableUdp,
                                            onCheckedChange = { enableUdp = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "TCP",
                                    subtitle = "DNS over TCP",
                                    trailing = {
                                        Switch(
                                            checked = enableTcp,
                                            onCheckedChange = { enableTcp = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "DNS-over-HTTPS (DoH)",
                                    subtitle = "Encrypted DNS over HTTPS",
                                    trailing = {
                                        Switch(
                                            checked = enableDoH,
                                            onCheckedChange = { enableDoH = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "DNS-over-TLS (DoT)",
                                    subtitle = "Encrypted DNS over TLS",
                                    trailing = {
                                        Switch(
                                            checked = enableDoT,
                                            onCheckedChange = { enableDoT = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "DNS-over-QUIC (DoQ)",
                                    subtitle = "Encrypted DNS over QUIC (DoH3)",
                                    trailing = {
                                        Switch(
                                            checked = enableDoQ,
                                            onCheckedChange = { enableDoQ = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                            }
                        }

                        // Parental Control
                        item {
                            SettingsSection(title = stringResource(R.string.parental_control)) {
                                SettingsRow(
                                    title = "Enable Parental Control",
                                    subtitle = "Block adult content and enforce safe search",
                                    trailing = {
                                        Switch(
                                            checked = parentalEnabled,
                                            onCheckedChange = { parentalEnabled = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = stringResource(R.string.safe_search),
                                    subtitle = stringResource(R.string.safe_search_summary),
                                    trailing = {
                                        Switch(
                                            checked = safeSearchEnforced,
                                            onCheckedChange = { safeSearchEnforced = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "Protection Level",
                                    subtitle = "Select filtering strictness: $parentalLevel",
                                    trailing = {
                                        androidx.compose.material3.Menu(
                                            onClick = { /* Show dropdown */ },
                                            content = { Text(text = parentalLevel) }
                                        )
                                    }
                                )
                            }
                        }

                        // Blocked Services
                        item {
                            SettingsSection(title = stringResource(R.string.blocked_services)) {
                                SettingsRow(
                                    title = "Block Social Media",
                                    subtitle = "Block Facebook, Twitter, Instagram, TikTok, etc.",
                                    trailing = {
                                        Switch(
                                            checked = blockSocialMedia,
                                            onCheckedChange = { blockSocialMedia = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "Block Gaming",
                                    subtitle = "Block gaming platforms and stores",
                                    trailing = {
                                        Switch(
                                            checked = blockGaming,
                                            onCheckedChange = { blockGaming = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "Block Streaming",
                                    subtitle = "Block video/music streaming services",
                                    trailing = {
                                        Switch(
                                            checked = blockStreaming,
                                            onCheckedChange = { blockStreaming = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "Block Gambling",
                                    subtitle = "Block gambling and betting sites",
                                    trailing = {
                                        Switch(
                                            checked = blockGambling,
                                            onCheckedChange = { blockGambling = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                                SanadDivider()
                                SettingsRow(
                                    title = "Block Adult Content",
                                    subtitle = "Block pornographic and adult sites",
                                    trailing = {
                                        Switch(
                                            checked = blockAdult,
                                            onCheckedChange = { blockAdult = it },
                                            enabled = parentalEnabled,
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                )
                            }
                        }

                        // Advanced Settings
                        item {
                            SettingsSection(title = stringResource(R.string.advanced_settings)) {
                                SettingsActionRow(
                                    title = stringResource(R.string.export_config),
                                    subtitle = "Export current configuration to file",
                                    icon = androidx.compose.material.icons.filled.CloudUpload,
                                    onClick = {
                                        scope.launch {
                                            val result = withContext(Dispatchers.IO) {
                                                SanadManager.getInstance(context).exportConfig()
                                            }
                                            scope.launch { snackbarHostState.showSnackbar("Config exported: $result") }
                                        }
                                    }
                                )
                                SanadDivider()
                                SettingsActionRow(
                                    title = stringResource(R.string.import_config),
                                    subtitle = "Import configuration from file",
                                    icon = androidx.compose.material.icons.filled.CloudDownload,
                                    onClick = {
                                        // TODO: File picker
                                        scope.launch { snackbarHostState.showSnackbar("Import config - TODO") }
                                    }
                                )
                                SanadDivider()
                                SettingsActionRow(
                                    title = stringResource(R.string.reset_defaults),
                                    subtitle = "Reset all settings to defaults",
                                    icon = androidx.compose.material.icons.filled.Restore,
                                    onClick = {
                                        // TODO: Confirm dialog
                                        scope.launch { snackbarHostState.showSnackbar("Reset to defaults - TODO") }
                                    }
                                )
                            }
                        }

                        // About
                        item {
                            SettingsSection(title = stringResource(R.string.about)) {
                                SettingsActionRow(
                                    title = stringResource(R.string.about),
                                    subtitle = stringResource(R.string.about_description),
                                    icon = androidx.compose.material.icons.filled.Info,
                                    onClick = {
                                        activity.startActivity(Intent(activity, AboutActivity::class.java))
                                    }
                                )
                                SanadDivider()
                                SettingsActionRow(
                                    title = stringResource(R.string.version),
                                    subtitle = "v1.0.2-debug",
                                    icon = androidx.compose.material.icons.filled.Settings,
                                    onClick = { /* No action */ }
                                )
                                SanadDivider()
                                SettingsActionRow(
                                    title = stringResource(R.string.license),
                                    subtitle = stringResource(R.string.about_license),
                                    icon = androidx.compose.material.icons.filled.Info,
                                    onClick = {
                                        // Open license
                                    }
                                )
                            }
                        }
                    }
                }
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsSection(
    title: String,
    content: @Composable () -> Unit
) {
    SanadCard(
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.primary
            )
            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(12.dp))
            content()
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsRow(
    title: String,
    subtitle: String,
    trailing: @Composable () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column {
            Text(text = title, style = MaterialTheme.typography.titleMedium)
            if (subtitle.isNotBlank()) {
                Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        trailing()
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsActionRow(
    title: String,
    subtitle: String,
    icon: ImageVector,
    onClick: () -> Unit
) {
    androidx.compose.material3.ListItem(
        modifier = Modifier.fillMaxWidth(),
        onClick = onClick,
        headlineContent = { Text(text = title, style = MaterialTheme.typography.titleMedium) },
        supportingContent = {
            if (subtitle.isNotBlank()) {
                Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        },
        leadingContent = {
            Icon(
                imageVector = icon,
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                tint = MaterialTheme.colorScheme.primary
            )
        },
        trailingContent = {
            Icon(
                imageVector = androidx.compose.material.icons.filled.ArrowBack,
                contentDescription = null,
                modifier = Modifier.size(24.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant
            )
        },
        colors = ListItemDefaults.listItemColors(
            containerColor = MaterialTheme.colorScheme.surface,
            contentColor = MaterialTheme.colorScheme.onSurface
        )
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsTextField(
    title: String,
    subtitle: String,
    value: String,
    onValueChange: (String) -> Unit,
    keyboardOptions: androidx.compose.ui.text.input.KeyboardOptions = androidx.compose.ui.text.input.KeyboardOptions.Default
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column {
            Text(text = title, style = MaterialTheme.typography.titleMedium)
            if (subtitle.isNotBlank()) {
                Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        androidx.compose.material3.TextField(
            value = value,
            onValueChange = onValueChange,
            modifier = Modifier.width(200.dp),
            keyboardOptions = keyboardOptions,
            singleLine = true,
            colors = androidx.compose.material3.TextFieldDefaults.textFieldColors(
                containerColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHighest
            )
        )
    }
}