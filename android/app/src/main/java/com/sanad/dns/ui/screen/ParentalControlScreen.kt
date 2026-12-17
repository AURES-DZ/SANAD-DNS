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
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.Bedtime
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.FamilySafety
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material.icons.filled.School
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Divider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetDefaults
import androidx.compose.material3.ModalBottomSheetState
import androidx.compose.material3.ModalBottomSheetValue
import androidx.compose.material3.rememberModalBottomSheetState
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
fun ParentalControlScreen(
    activity: Activity,
    viewModel: MainViewModel = viewModel(),
    onNavigateBack: () -> Unit
) {
    enableEdgeToEdge(activity)
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    // Modal bottom sheet for schedules
    val bedtimeSheetState = rememberModalBottomSheetState(initialValue = ModalBottomSheetValue.Hidden)
    val schoolSheetState = rememberModalBottomSheetState(initialValue = ModalBottomSheetValue.Hidden)

    // Settings state
    val parentalEnabled by remember { mutableStateOf(false) }
    val safeSearchEnforced by remember { mutableStateOf(true) }
    val parentalLevel by remember { mutableStateOf("moderate") }
    val blockSocialMedia by remember { mutableStateOf(false) }
    val blockGaming by remember { mutableStateOf(false) }
    val blockStreaming by remember { mutableStateOf(false) }
    val blockGambling by remember { mutableStateOf(true) }
    val blockAdult by remember { mutableStateOf(true) }

    // Schedule state
    val bedtimeEnabled by remember { mutableStateOf(false) }
    val bedtimeStart by remember { mutableStateOf("22:00") }
    val bedtimeEnd by remember { mutableStateOf("07:00") }
    val bedtimeLevel by remember { mutableStateOf("strict") }

    val schoolEnabled by remember { mutableStateOf(false) }
    val schoolStart by remember { mutableStateOf("08:00") }
    val schoolEnd by remember { mutableStateOf("15:00") }
    val schoolLevel by remember { mutableStateOf("moderate") }

    SanadTheme {
        Scaffold(
            topBar = {
                SanadTopAppBar(
                    title = stringResource(R.string.parental_control),
                    navigationIcon = {
                        IconButton(onClick = onNavigateBack) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.ArrowBack,
                                contentDescription = stringResource(R.string.cancel)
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
                    androidx.compose.foundation.lazy.LazyColumn(
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        // Main Toggle
                        item {
                            SanadCard(modifier = Modifier.fillMaxWidth()) {
                                Column(modifier = Modifier.padding(16.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column {
                                            Text(
                                                text = "Parental Control",
                                                style = MaterialTheme.typography.headlineSmall
                                            )
                                            Text(
                                                text = "Block adult content and enforce safe search",
                                                style = MaterialTheme.typography.bodyMedium,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant
                                            )
                                        }
                                        Switch(
                                            checked = parentalEnabled,
                                            onCheckedChange = { parentalEnabled = it },
                                            colors = androidx.compose.material3.SwitchDefaults.colors(
                                                thumbColor = MaterialTheme.colorScheme.primary,
                                                trackColor = MaterialTheme.colorScheme.primaryContainer
                                            )
                                        )
                                    }
                                }
                            }
                        }

                        // Safe Search
                        item {
                            if (parentalEnabled) {
                                SanadCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(16.dp)) {
                                        SettingsRow(
                                            title = stringResource(R.string.safe_search),
                                            subtitle = stringResource(R.string.safe_search_summary),
                                            trailing = {
                                                Switch(
                                                    checked = safeSearchEnforced,
                                                    onCheckedChange = { safeSearchEnforced = it },
                                                    colors = androidx.compose.material3.SwitchDefaults.colors(
                                                        thumbColor = MaterialTheme.colorScheme.primary,
                                                        trackColor = MaterialTheme.colorScheme.primaryContainer
                                                    )
                                                )
                                            }
                                        )
                                    }
                                }
                            }
                        }

                        // Protection Level
                        item {
                            if (parentalEnabled) {
                                SanadCard(modifier = Modifier.fillMaxWidth()) {
                                    Column(modifier = Modifier.padding(16.dp)) {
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
                            }
                        }

                        // Blocked Services
                        item {
                            if (parentalEnabled) {
                                SettingsSection(title = stringResource(R.string.blocked_services)) {
                                    SettingsRow(
                                        title = "Block Social Media",
                                        subtitle = "Block Facebook, Twitter, Instagram, TikTok, etc.",
                                        trailing = {
                                            Switch(
                                                checked = blockSocialMedia,
                                                onCheckedChange = { blockSocialMedia = it },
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
                                                colors = androidx.compose.material3.SwitchDefaults.colors(
                                                    thumbColor = MaterialTheme.colorScheme.primary,
                                                    trackColor = MaterialTheme.colorScheme.primaryContainer
                                                )
                                            )
                                        }
                                    )
                                }
                            }
                        }

                        // Schedules
                        item {
                            if (parentalEnabled) {
                                SettingsSection(title = "Schedules") {
                                    // Bedtime Schedule
                                    SettingsActionRow(
                                        title = "Bedtime Schedule",
                                        subtitle = "Set time when stricter filtering applies (${if (bedtimeEnabled) "$bedtimeStart - $bedtimeEnd ($bedtimeLevel)" else "Disabled"})",
                                        icon = androidx.compose.material.icons.filled.Bedtime,
                                        onClick = { scope.launch { bedtimeSheetState.show() } }
                                    )
                                    SanadDivider()
                                    // School Hours
                                    SettingsActionRow(
                                        title = "School Hours",
                                        subtitle = "Set school hours with custom filtering (${if (schoolEnabled) "$schoolStart - $schoolEnd ($schoolLevel)" else "Disabled"})",
                                        icon = androidx.compose.material.icons.filled.School,
                                        onClick = { scope.launch { schoolSheetState.show() } }
                                    )
                                }
                            }
                        }

                        // Disabled state
                        item {
                            if (!parentalEnabled) {
                                SanadEmptyState(
                                    modifier = Modifier.fillMaxWidth(),
                                    icon = androidx.compose.material.icons.filled.FamilySafety,
                                    title = "Parental Control Disabled",
                                    message = "Enable parental control to configure content filtering, safe search, and schedules",
                                    actionText = "Enable Now",
                                    onActionClick = { parentalEnabled = true }
                                )
                            }
                        }
                    }
                }
            }
        )

        // Bedtime Schedule Bottom Sheet
        ModalBottomSheet(
            sheetState = bedtimeSheetState,
            sheetContent = {
                ScheduleBottomSheet(
                    title = "Bedtime Schedule",
                    icon = androidx.compose.material.icons.filled.Bedtime,
                    enabled = bedtimeEnabled,
                    onEnabledChange = { bedtimeEnabled = it },
                    startTime = bedtimeStart,
                    onStartTimeChange = { bedtimeStart = it },
                    endTime = bedtimeEnd,
                    onEndTimeChange = { bedtimeEnd = it },
                    level = bedtimeLevel,
                    onLevelChange = { bedtimeLevel = it },
                    onDismiss = { scope.launch { bedtimeSheetState.hide() } },
                    snackbarHostState = snackbarHostState,
                    scope = scope
                )
            }
        )

        // School Hours Bottom Sheet
        ModalBottomSheet(
            sheetState = schoolSheetState,
            sheetContent = {
                ScheduleBottomSheet(
                    title = "School Hours",
                    icon = androidx.compose.material.icons.filled.School,
                    enabled = schoolEnabled,
                    onEnabledChange = { schoolEnabled = it },
                    startTime = schoolStart,
                    onStartTimeChange = { schoolStart = it },
                    endTime = schoolEnd,
                    onEndTimeChange = { schoolEnd = it },
                    level = schoolLevel,
                    onLevelChange = { schoolLevel = it },
                    onDismiss = { scope.launch { schoolSheetState.hide() } },
                    snackbarHostState = snackbarHostState,
                    scope = scope
                )
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ScheduleBottomSheet(
    title: String,
    icon: ImageVector,
    enabled: Boolean,
    onEnabledChange: (Boolean) -> Unit,
    startTime: String,
    onStartTimeChange: (String) -> Unit,
    endTime: String,
    onEndTimeChange: (String) -> Unit,
    level: String,
    onLevelChange: (String) -> Unit,
    onDismiss: () -> Unit,
    snackbarHostState: SnackbarHostState,
    scope: kotlinx.coroutines.CoroutineScope
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(16.dp)
            .height(400.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        // Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    modifier = Modifier.size(24.dp),
                    tint = MaterialTheme.colorScheme.primary
                )
                Text(text = title, style = MaterialTheme.typography.titleLarge)
            }
            IconButton(onClick = onDismiss) {
                Icon(
                    imageVector = androidx.compose.material.icons.filled.Close,
                    contentDescription = "Close"
                )
            }
        }

        androidx.compose.material3.Divider()

        // Enabled toggle
        SettingsRow(
            title = "Enabled",
            subtitle = "Enable this schedule",
            trailing = {
                Switch(
                    checked = enabled,
                    onCheckedChange = onEnabledChange,
                    colors = androidx.compose.material3.SwitchDefaults.colors(
                        thumbColor = MaterialTheme.colorScheme.primary,
                        trackColor = MaterialTheme.colorScheme.primaryContainer
                    )
                )
            }
        )

        androidx.compose.material3.Divider()

        // Start time
        SettingsTextField(
            title = "Start Time",
            subtitle = "When stricter filtering begins (24h format)",
            value = startTime,
            onValueChange = onStartTimeChange,
            keyboardOptions = androidx.compose.ui.text.input.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Datetime)
        )

        androidx.compose.material3.Divider()

        // End time
        SettingsTextField(
            title = "End Time",
            subtitle = "When normal filtering resumes (24h format)",
            value = endTime,
            onValueChange = onEndTimeChange,
            keyboardOptions = androidx.compose.ui.text.input.KeyboardOptions(keyboardType = androidx.compose.ui.text.input.KeyboardType.Datetime)
        )

        androidx.compose.material3.Divider()

        // Level
        SettingsRow(
            title = "Protection Level",
            subtitle = "Filtering strictness during schedule: $level",
            trailing = {
                androidx.compose.material3.Menu(
                    onClick = { /* Show dropdown */ },
                    content = { Text(text = level) }
                )
            }
        )

        androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(24.dp))

        // Save button
        androidx.compose.material3.FilledButton(
            onClick = {
                scope.launch { snackbarHostState.showSnackbar("$title saved") }
                onDismiss()
            },
            modifier = Modifier.fillMaxWidth(),
            shape = androidx.compose.foundation.shape.RoundedCornerShape(12.dp)
        ) {
            Text(text = "Save", style = MaterialTheme.typography.labelLarge)
        }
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
        colors = androidx.compose.material3.ListItemDefaults.listItemColors(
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
    )
}