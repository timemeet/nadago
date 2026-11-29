package app.nadago.nadago

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.ClipData
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.wifi.aware.AttachCallback
import android.net.wifi.aware.WifiAwareManager
import android.net.wifi.aware.WifiAwareSession
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import android.os.StatFs
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.UUID

/**
 * Native Android radio bearer & capability bridge for `app.nadago/bearer`.
 * Provides:
 * - Real BLE scanning & advertising for Nadago / Huawei Share (FDCE) / MTA (3331) / Quick Share (FEF3)
 * - Runtime probing of Wi-Fi Aware (NAN), Wi-Fi Direct, and Android 2026 Quick Share <-> AirDrop bridge
 * - System-level Quick Share <-> AirDrop delegation when supported by host OS/GMS.
 */
class RadioBearerPlugin(
    private val context: Context,
    messenger: BinaryMessenger,
) : MethodChannel.MethodCallHandler {

    private val channel = MethodChannel(messenger, CHANNEL_NAME)
    private val mainHandler = Handler(Looper.getMainLooper())
    private var scanning = false
    private var advertising = false
    private var p2pChannel: WifiP2pManager.Channel? = null
    private var awareSession: WifiAwareSession? = null
    private val pendingPermissionCallbacks = mutableListOf<(Boolean) -> Unit>()
    private var permissionRequestInFlight = false

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) {
            val record = result.scanRecord ?: return
            val mfg = mutableListOf<Int>()
            val sparse = record.manufacturerSpecificData
            if (sparse != null && sparse.size() > 0) {
                val companyId = sparse.keyAt(0)
                val data = sparse.valueAt(0)
                mfg.add(companyId and 0xFF)
                mfg.add((companyId shr 8) and 0xFF)
                data?.forEach { mfg.add(it.toInt() and 0xFF) }
            }
            val svcMap = mutableMapOf<String, List<Int>>()
            record.serviceData?.forEach { (uuid, bytes) ->
                svcMap[uuid.uuid.toString().uppercase()] = bytes.map { it.toInt() and 0xFF }
            }
            mainHandler.post {
                channel.invokeMethod(
                    "onBleDiscovered",
                    mapOf(
                        "id" to (result.device?.address ?: ""),
                        "name" to (record.deviceName ?: ""),
                        "rssi" to result.rssi,
                        "manufacturerData" to mfg,
                        "serviceData" to svcMap,
                    ),
                )
            }
        }
    }

    private val advertiseCallback = object : AdvertiseCallback() {}

    init {
        channel.setMethodCallHandler(this)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "getCapabilities" -> result.success(probeCapabilities())
            "probeWifiAware" -> result.success(hasWifiAware())
            "startBleScan" -> result.success(startBleScan())
            "stopBleScan" -> {
                stopBleScan()
                result.success(true)
            }
            "startBleAdvertise" -> result.success(startBleAdvertise())
            "stopBleAdvertise" -> {
                stopBleAdvertise()
                result.success(true)
            }
            "openSystemQuickShareBridge" -> {
                val paths = call.argument<List<String>>("paths").orEmpty()
                result.success(openSystemShareSheet(paths))
            }
            "createTemporaryP2pGroup" -> ensureNearbyPermissions { granted ->
                if (granted) {
                    createTemporaryP2pGroup(result)
                } else {
                    result.error("permission_denied", "NEARBY_WIFI_DEVICES permission required", null)
                }
            }
            "removeTemporaryP2pGroup", "leaveTemporaryHotspot" -> {
                removeTemporaryP2pGroup()
                result.success(true)
            }
            "startWifiAwareSession" -> ensureNearbyPermissions { granted ->
                if (granted) {
                    startWifiAwareSession(result)
                } else {
                    result.success(false)
                }
            }
            "stopWifiAwareSession" -> {
                awareSession?.close()
                awareSession = null
                result.success(true)
            }
            "getAvailableDiskBytes" -> {
                val path = call.argument<String>("path")
                result.success(getAvailableDiskBytes(path))
            }
            else -> result.notImplemented()
        }
    }

    private fun getAvailableDiskBytes(path: String?): Long? =
        runCatching {
            val target = if (!path.isNullOrBlank()) File(path) else context.filesDir
            StatFs(target.absolutePath).availableBytes
        }.getOrNull()

    @SuppressLint("MissingPermission")
    private fun startBleScan(): Boolean {
        if (scanning) return true
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val scanner = btManager?.adapter?.bluetoothLeScanner ?: return false
        return runCatching {
            val settings = ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
                .build()
            scanner.startScan(null, settings, scanCallback)
            scanning = true
            true
        }.getOrDefault(false)
    }

    @SuppressLint("MissingPermission")
    private fun stopBleScan() {
        if (!scanning) return
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        runCatching { btManager?.adapter?.bluetoothLeScanner?.stopScan(scanCallback) }
        scanning = false
    }

    @SuppressLint("MissingPermission")
    private fun startBleAdvertise(): Boolean {
        if (advertising) return true
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val advertiser = btManager?.adapter?.bluetoothLeAdvertiser ?: return false
        return runCatching {
            val settings = AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setConnectable(true)
                .build()
            val data = AdvertiseData.Builder()
                .setIncludeDeviceName(true)
                .addServiceUuid(ParcelUuid(UUID.fromString("00003331-0000-1000-8000-00805F9B34FB")))
                .build()
            advertiser.startAdvertising(settings, data, advertiseCallback)
            advertising = true
            true
        }.getOrDefault(false)
    }

    @SuppressLint("MissingPermission")
    private fun stopBleAdvertise() {
        if (!advertising) return
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        runCatching { btManager?.adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback) }
        advertising = false
    }

    private fun probeCapabilities(): Map<String, Any> {
        val pm = context.packageManager
        val isHuaweiDual = Build.MANUFACTURER.equals("HUAWEI", ignoreCase = true) && !hasGms(pm)
        return mapOf(
            "platform" to if (isHuaweiDual) "huawei_dual_framework" else "android",
            "osMajorVersion" to Build.VERSION.SDK_INT,
            "hasBle" to pm.hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE),
            "hasMulticastEntitlement" to true,
            "hasWifiAware" to hasWifiAware(),
            "hasWifiDirectGo" to pm.hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT),
            "hasHotspotJoinApi" to (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q),
            "hasNativeAwdl" to false,
            "hasNl80211RawAwdl" to false,
            "hasSystemQuickShareAirDropBridge" to hasSystemQuickShareAirDropBridge(pm),
        )
    }

    private fun hasWifiAware(): Boolean {
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)) {
            return false
        }
        val manager = context.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
        return manager?.isAvailable == true
    }

    private fun hasGms(pm: PackageManager): Boolean =
        runCatching { pm.getPackageInfo("com.google.android.gms", 0) }.isSuccess

    private fun hasSystemQuickShareAirDropBridge(pm: PackageManager): Boolean {
        if (!hasGms(pm)) return false
        val extensionPackages = listOf(
            "com.google.android.gms.nearby.airdrop",
            "com.google.android.quickshare.extension",
            "com.samsung.android.app.sharelive",
        )
        if (extensionPackages.any { pkg -> runCatching { pm.getPackageInfo(pkg, 0) }.isSuccess }) {
            return true
        }
        return Build.VERSION.SDK_INT >= 36 &&
            Build.MANUFACTURER.equals("Google", ignoreCase = true)
    }

    private fun openSystemShareSheet(paths: List<String>): Boolean {
        if (paths.isEmpty()) return false
        val authority = "${context.packageName}.fileprovider"
        val uris = ArrayList<Uri>()
        for (rawPath in paths) {
            val file = File(rawPath)
            if (!file.isFile) continue
            val uri = runCatching { FileProvider.getUriForFile(context, authority, file) }
                .getOrNull() ?: continue
            uris.add(uri)
        }
        if (uris.isEmpty()) return false

        val intent = if (uris.size == 1) {
            Intent(Intent.ACTION_SEND).apply {
                type = "*/*"
                putExtra(Intent.EXTRA_STREAM, uris.first())
                clipData = ClipData.newRawUri("Nadago", uris.first())
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        } else {
            Intent(Intent.ACTION_SEND_MULTIPLE).apply {
                type = "*/*"
                putParcelableArrayListExtra(Intent.EXTRA_STREAM, uris)
                val clip = ClipData.newRawUri("Nadago", uris.first())
                for (i in 1 until uris.size) {
                    clip.addItem(ClipData.Item(uris[i]))
                }
                clipData = clip
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
        }
        val chooser = Intent.createChooser(intent, "通过系统原生分享").apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return runCatching {
            context.startActivity(chooser)
            true
        }.getOrDefault(false)
    }

    private fun requiredNearbyPermissions(): Array<String> {
        val perms = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            perms.add(Manifest.permission.NEARBY_WIFI_DEVICES)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            perms.add(Manifest.permission.BLUETOOTH_SCAN)
            perms.add(Manifest.permission.BLUETOOTH_ADVERTISE)
            perms.add(Manifest.permission.BLUETOOTH_CONNECT)
        }
        return perms.toTypedArray()
    }

    private fun ensureNearbyPermissions(onResult: (Boolean) -> Unit) {
        val missing = requiredNearbyPermissions().filter {
            ContextCompat.checkSelfPermission(context, it) != PackageManager.PERMISSION_GRANTED
        }
        if (missing.isEmpty()) {
            onResult(true)
            return
        }
        val activity = context as? Activity
        if (activity == null) {
            onResult(false)
            return
        }
        pendingPermissionCallbacks.add(onResult)
        if (!permissionRequestInFlight) {
            permissionRequestInFlight = true
            ActivityCompat.requestPermissions(
                activity,
                missing.toTypedArray(),
                REQ_NEARBY_PERMISSIONS,
            )
        }
    }

    fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ): Boolean {
        if (requestCode != REQ_NEARBY_PERMISSIONS) return false
        permissionRequestInFlight = false
        val nearbyOk = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.NEARBY_WIFI_DEVICES,
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            grantResults.all { it == PackageManager.PERMISSION_GRANTED }
        }
        val callbacks = pendingPermissionCallbacks.toList()
        pendingPermissionCallbacks.clear()
        callbacks.forEach { it(nearbyOk) }
        return true
    }

    @SuppressLint("MissingPermission")
    private fun createTemporaryP2pGroup(result: MethodChannel.Result) {
        val manager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
        if (manager == null) {
            result.error("p2p_unavailable", "WifiP2pManager unavailable", null)
            return
        }
        val ch = p2pChannel ?: manager.initialize(context, mainHandler.looper, null).also {
            p2pChannel = it
        }
        fun pollGroupInfo(attemptsLeft: Int) {
            manager.requestGroupInfo(ch) { group ->
                val ssid = group?.networkName.orEmpty()
                val pass = group?.passphrase.orEmpty()
                if (group != null && ssid.isNotEmpty() && pass.isNotEmpty()) {
                    result.success(
                        mapOf(
                            "ssid" to ssid,
                            "passphrase" to pass,
                            "goIp" to "192.168.49.1",
                            "frequency" to if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) group.frequency else 2437,
                        ),
                    )
                } else if (attemptsLeft > 0) {
                    mainHandler.postDelayed({ pollGroupInfo(attemptsLeft - 1) }, 300)
                } else {
                    result.error("p2p_group_info", "Wi-Fi Direct group created but info unavailable", null)
                }
            }
        }
        manager.createGroup(ch, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                pollGroupInfo(6)
            }

            override fun onFailure(reason: Int) {
                // Code 2 (BUSY) often means a previous group is still active; try reading it.
                if (reason == WifiP2pManager.BUSY) {
                    pollGroupInfo(2)
                } else {
                    result.error("p2p_create_failed", "createGroup failed with code $reason", null)
                }
            }
        })
    }

    @SuppressLint("MissingPermission")
    private fun removeTemporaryP2pGroup() {
        val manager = context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager ?: return
        val ch = p2pChannel ?: return
        runCatching { manager.removeGroup(ch, null) }
    }

    private fun startWifiAwareSession(result: MethodChannel.Result) {
        if (!hasWifiAware()) {
            result.success(false)
            return
        }
        val manager = context.getSystemService(Context.WIFI_AWARE_SERVICE) as? WifiAwareManager
        if (manager == null) {
            result.success(false)
            return
        }
        manager.attach(
            object : AttachCallback() {
                override fun onAttached(session: WifiAwareSession) {
                    awareSession?.close()
                    awareSession = session
                    mainHandler.post { result.success(true) }
                }

                override fun onAttachFailed() {
                    mainHandler.post { result.success(false) }
                }
            },
            mainHandler,
        )
    }

    fun close() {
        stopBleScan()
        stopBleAdvertise()
        removeTemporaryP2pGroup()
        awareSession?.close()
        awareSession = null
        channel.setMethodCallHandler(null)
    }

    companion object {
        const val CHANNEL_NAME = "app.nadago/bearer"
        private const val REQ_NEARBY_PERMISSIONS = 473
    }
}
