package app.nadago.nadago

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.util.UUID
import java.util.concurrent.Executors

class MainActivity : FlutterActivity() {
    private val io = Executors.newSingleThreadExecutor()
    private val pending = mutableListOf<String>()
    private var ready = false
    private lateinit var channel: MethodChannel
    private var radioBearer: RadioBearerPlugin? = null
    private var export: Pair<File, MethodChannel.Result>? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        radioBearer = RadioBearerPlugin(this, flutterEngine.dartExecutor.binaryMessenger)
        channel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "app.nadago/files")
        channel.setMethodCallHandler { call, result ->
            when (call.method) {
                "takeIncoming" -> {
                    ready = true
                    result.success(pending.toList())
                    pending.clear()
                }
                "export" -> {
                    val path = call.argument<String>("path")
                    val file = path?.let(::File)
                    val root = File(dataDir, "app_flutter").canonicalFile
                    if (file == null || !file.canonicalPath.startsWith(root.canonicalPath + File.separator) || !file.isFile || export != null) {
                        result.error("export", "File cannot be exported", null)
                    } else {
                        export = file to result
                        startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = call.argument<String>("type") ?: "application/octet-stream"
                            putExtra(Intent.EXTRA_TITLE, call.argument<String>("name") ?: file.name)
                        }, SAVE_DOCUMENT)
                    }
                }
                else -> result.notImplemented()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null) importShare(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        importShare(intent)
    }

    @Suppress("DEPRECATION")
    private fun importShare(intent: Intent) {
        val streams = when (intent.action) {
            Intent.ACTION_SEND -> listOfNotNull(intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM))
            Intent.ACTION_SEND_MULTIPLE -> intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM).orEmpty()
            else -> return
        }.filter { it.scheme == "content" }.distinct().take(50)
        if (streams.isEmpty()) return

        io.execute {
            val paths = streams.mapNotNull { uri ->
                try {
                    val title = contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
                        ?.use { if (it.moveToFirst()) it.getString(0) else null }
                    val safeName = title?.map { if (it.isLetterOrDigit() || it in " ._-()") it else '_' }
                        ?.joinToString("")?.trim()?.take(55)?.takeUnless { it.isEmpty() || it == "." || it == ".." }
                        ?: "shared-file"
                    val folder = File(cacheDir, "share-${UUID.randomUUID()}")
                    check(folder.mkdir())
                    val target = File(folder, safeName)
                    try {
                        val input = contentResolver.openInputStream(uri) ?: error("No file data")
                        input.use { source -> target.outputStream().use { source.copyTo(it) } }
                        target.absolutePath
                    } catch (error: Exception) {
                        folder.deleteRecursively()
                        throw error
                    }
                } catch (_: Exception) {
                    null
                }
            }
            runOnUiThread {
                if (ready) {
                    if (paths.isNotEmpty()) channel.invokeMethod("incoming", paths)
                    if (paths.size != streams.size) channel.invokeMethod("importError", null)
                } else {
                    pending.addAll(paths)
                }
            }
        }
    }

    @Deprecated("Activity result routed from the native document picker")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != SAVE_DOCUMENT) return
        val (source, reply) = export ?: return
        export = null
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) {
            reply.success(null)
            return
        }
        io.execute {
            val outcome = runCatching {
                val target = contentResolver.openOutputStream(uri) ?: error("No save destination")
                target.use { output -> source.inputStream().use { it.copyTo(output) } }
            }
            runOnUiThread {
                outcome.fold({ reply.success(null) }, { reply.error("export", it.message, null) })
            }
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        if (radioBearer?.onRequestPermissionsResult(requestCode, permissions, grantResults) == true) {
            return
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
    }

    override fun onDestroy() {
        radioBearer?.close()
        radioBearer = null
        super.onDestroy()
    }

    companion object {
        private const val SAVE_DOCUMENT = 472
    }
}
