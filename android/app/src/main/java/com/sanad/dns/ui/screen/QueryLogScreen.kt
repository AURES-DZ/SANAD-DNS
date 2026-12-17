package com.sanad.dns.ui.screen

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.FilterList
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Timer
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Divider
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.PullToRefreshBox
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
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
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QueryLogScreen(
    activity: Activity,
    viewModel: MainViewModel = viewModel(),
    onNavigateBack: () -> Unit
) {
    enableEdgeToEdge(activity)
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current

    // State
    val queryLogEntries by remember { mutableStateOf<List<QueryLogEntry>>(emptyList()) }
    val isLoading by remember { mutableStateOf(false) }
    val filterText by remember { mutableStateOf("") }
    val showFilterDialog by remember { mutableStateOf(false) }
    val selectedFilter by remember { mutableStateOf(QueryLogFilter.All) }
    val refreshState by remember { mutableStateOf(PullToRefreshBox.State()) }

    // Load query log on first composition
    androidx.compose.runtime.LaunchedEffect(Unit) {
        loadQueryLog()
    }

    fun loadQueryLog() {
        isLoading = true
        scope.launch {
            val entries = withContext(Dispatchers.IO) {
                SanadManager.getInstance(context).queryLog(limit = 100)
            }
            // Convert from SanadManager.QueryLogEntry to our local model
            val converted = entries.map { entry ->
                QueryLogEntry(
                    id = entry.id,
                    timestamp = entry.timestamp,
                    client = entry.client,
                    domain = entry.domain,
                    type = entry.type,
                    result = entry.result,
                    latencyMs = entry.latencyMs,
                    protocol = entry.protocol
                )
            }
            queryLogEntries = converted
            isLoading = false
        }
    }

    fun exportCsv() {
        scope.launch {
            val csv = withContext(Dispatchers.IO) {
                SanadManager.getInstance(context).exportQueryLogCsv(1000)
            }
            // Copy to clipboard
            val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val clip = ClipData.newPlainText("Query Log CSV", csv)
            clipboard.primaryClip = clip
            scope.launch { snackbarHostState.showSnackbar("CSV copied to clipboard") }
        }
    }

    fun clearLog() {
        scope.launch {
            withContext(Dispatchers.IO) {
                SanadManager.getInstance(context).clearQueryLog()
            }
            loadQueryLog()
            scope.launch { snackbarHostState.showSnackbar("Query log cleared") }
        }
    }

    val filteredEntries = queryLogEntries.filter { entry ->
        (filterText.isBlank() || entry.domain.contains(filterText, ignoreCase = true) || entry.client.contains(filterText, ignoreCase = true)) &&
        (selectedFilter == QueryLogFilter.All || entry.result == selectedFilter.result)
    }

    SanadTheme {
        Scaffold(
            topBar = {
                SanadTopAppBar(
                    title = stringResource(R.string.query_log),
                    navigationIcon = {
                        IconButton(onClick = onNavigateBack) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.ArrowBack,
                                contentDescription = stringResource(R.string.cancel)
                            )
                        }
                    },
                    actions = {
                        IconButton(onClick = { showFilterDialog = true }) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.FilterList,
                                contentDescription = stringResource(R.string.filter)
                            )
                        }
                        IconButton(onClick = { loadQueryLog() }) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.Refresh,
                                contentDescription = stringResource(R.string.refresh)
                            )
                        }
                        IconButton(onClick = { exportCsv() }) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.Download,
                                contentDescription = stringResource(R.string.export)
                            )
                        }
                        IconButton(onClick = { clearLog() }) {
                            Icon(
                                imageVector = androidx.compose.material.icons.filled.Delete,
                                contentDescription = stringResource(R.string.clear)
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
                    Column(
                        modifier = Modifier.fillMaxSize()
                    ) {
                        // Search bar
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(16.dp)
                        ) {
                            androidx.compose.material3.TextField(
                                value = filterText,
                                onValueChange = { filterText = it },
                                modifier = Modifier.fillMaxWidth(),
                                placeholder = { Text(text = stringResource(R.string.search)) },
                                leadingIcon = {
                                    Icon(
                                        imageVector = androidx.compose.material.icons.filled.Search,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                },
                                singleLine = true,
                                colors = androidx.compose.material3.TextFieldDefaults.textFieldColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                    focusedContainerColor = MaterialTheme.colorScheme.surfaceContainerHighest
                                )
                            )
                        }

                        // Query log list
                        PullToRefreshBox(
                            state = refreshState,
                            modifier = Modifier.fillMaxSize(),
                            refreshing = isLoading,
                            onRefresh = { loadQueryLog() }
                        ) {
                            if (isLoading && queryLogEntries.isEmpty()) {
                                Box(
                                    modifier = Modifier.fillMaxSize(),
                                    contentAlignment = Alignment.Center
                                ) {
                                    androidx.compose.material3.CircularProgressIndicator()
                                }
                            } else if (filteredEntries.isEmpty()) {
                                SanadEmptyState(
                                    modifier = Modifier.fillMaxSize(),
                                    icon = androidx.compose.material.icons.filled.ListAlt,
                                    title = stringResource(R.string.query_log_empty),
                                    message = if (filterText.isNotBlank()) "No queries match '$filterText'" else "Start the DNS engine to see queries"
                                )
                            } else {
                                LazyColumn(
                                    modifier = Modifier.fillMaxSize(),
                                    contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
                                    verticalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    itemsIndexed(filteredEntries) { index, entry ->
                                        QueryLogItem(entry = entry, index = index)
                                        if (index < filteredEntries.lastIndex) {
                                            SanadDivider(modifier = Modifier.padding(horizontal = 16.dp))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        )
    }

    // Filter dialog
    if (showFilterDialog) {
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { showFilterDialog = false },
            title = { Text(text = stringResource(R.string.filter), style = MaterialTheme.typography.titleLarge) },
            text = {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    QueryLogFilter.values().forEach { filter ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(text = filter.label, style = MaterialTheme.typography.bodyLarge)
                            RadioButton(
                                selected = selectedFilter == filter,
                                onClick = { selectedFilter = filter; showFilterDialog = false },
                                colors = androidx.compose.material3.RadioButtonDefaults.colors(
                                    selectedColor = MaterialTheme.colorScheme.primary,
                                    unselectedColor = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            )
                        }
                    }
                }
            },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = { showFilterDialog = false }) {
                    Text(text = stringResource(R.string.ok))
                }
            }
        )
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun QueryLogItem(
    entry: QueryLogEntry,
    index: Int
) {
    val timeFormat = remember { SimpleDateFormat("HH:mm:ss.SSS", Locale.getDefault()) }
    val dateFormat = remember { SimpleDateFormat("MMM dd", Locale.getDefault()) }
    val time = timeFormat.format(Date(entry.timestamp))
    val date = dateFormat.format(Date(entry.timestamp))

    val resultColor = when (entry.result) {
        QueryLogResult.Blocked -> MaterialTheme.colorScheme.error
        QueryLogResult.Allowed -> MaterialTheme.colorScheme.success
        QueryLogResult.Cached -> MaterialTheme.colorScheme.primary
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }

    val resultIcon = when (entry.result) {
        QueryLogResult.Blocked -> androidx.compose.material.icons.filled.Block
        QueryLogResult.Allowed -> androidx.compose.material.icons.filled.CheckCircle
        QueryLogResult.Cached -> androidx.compose.material.icons.filled.Storage
        else -> androidx.compose.material.icons.filled.Help
    }

    SanadCard(
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = entry.domain,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = androidx.compose.ui.text.TextOverflow.Ellipsis
                    )
                    Text(
                        text = "${entry.client} • $date $time",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(
                        imageVector = resultIcon,
                        contentDescription = entry.result.label,
                        modifier = Modifier.size(20.dp),
                        tint = resultColor
                    )
                    Text(
                        text = entry.result.label,
                        style = MaterialTheme.typography.labelMedium,
                        color = resultColor
                    )
                }
            }

            androidx.compose.foundation.layout.Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(
                            imageVector = androidx.compose.material.icons.filled.Dns,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "${entry.type} • ${entry.protocol}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                        Icon(
                            imageVector = androidx.compose.material.icons.filled.Timer,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                            tint = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        Text(
                            text = "${entry.latencyMs} ms",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                IconButton(onClick = {
                    val clipboard = LocalContext.current.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val clip = ClipData.newPlainText("Domain", entry.domain)
                    clipboard.primaryClip = clip
                    // Show toast via snackbar would need scope
                }) {
                    Icon(
                        imageVector = androidx.compose.material.icons.filled.ContentCopy,
                        contentDescription = "Copy domain",
                        modifier = Modifier.size(20.dp),
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

data class QueryLogEntry(
    val id: Long,
    val timestamp: Long,
    val client: String,
    val domain: String,
    val type: String,
    val result: QueryLogResult,
    val latencyMs: Long,
    val protocol: String
)

enum class QueryLogResult(val label: String) {
    Blocked("Blocked"),
    Allowed("Allowed"),
    Cached("Cached"),
    Unknown("Unknown")
}

enum class QueryLogFilter(val label: String, val result: QueryLogResult?) {
    All("All", null),
    Blocked("Blocked", QueryLogResult.Blocked),
    Allowed("Allowed", QueryLogResult.Allowed),
    Cached("Cached", QueryLogResult.Cached)
}