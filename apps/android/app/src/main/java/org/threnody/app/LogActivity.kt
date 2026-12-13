package org.threnody.app

import android.app.Activity
import android.bluetooth.BluetoothDevice
import android.graphics.Typeface
import android.os.Bundle
import android.text.method.ScrollingMovementMethod
import android.view.ViewGroup.LayoutParams.MATCH_PARENT
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Diagnostics: identities, the node's event log, and manual Bluetooth and
 * Wi-Fi Direct controls for testing transports.
 */
/** How long "Let anyone nearby connect" lasts. */
private const val DISCOVERABLE_SECONDS = 300u

class LogActivity : Activity() {
    private var node: ThrenodyNode? = null
    private lateinit var log: TextView
    private var seen: List<Pair<BluetoothDevice, Int>> = emptyList()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Privacy.apply(this)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val bar = TopBar(this) { finish() }.apply { title.text = "Diagnostics" }
        val body = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), 0, dp(16), 0)
        }
        val header = label("", 12f, R.color.muted).apply { setTextIsSelectable(true); typeface = Typeface.MONOSPACE }
        val target = EditText(this).apply { hint = "ble <n> after a scan"; wrapping(newlines = false, max = 3) }
        fun button(text: String, onClick: () -> Unit) = Button(this).apply {
            this.text = text
            isAllCaps = false
            setOnClickListener { onClick() }
        }
        val row1 = LinearLayout(this).apply {
            addView(button("Start Bluetooth") {
                if (Bluetooth.permitted(this@LogActivity)) startBluetooth() else requestPermissions(Bluetooth.permissions, 1)
            }, LinearLayout.LayoutParams(0, -2, 1f))
            addView(button("Scan Bluetooth") {
                if (Bluetooth.permitted(this@LogActivity)) scanBluetooth() else requestPermissions(Bluetooth.permissions, 2)
            }, LinearLayout.LayoutParams(0, -2, 1f))
        }
        val row2 = LinearLayout(this).apply {
            addView(button("Dial") { dial(target.text.toString().trim()) }, LinearLayout.LayoutParams(0, -2, 1f))
            addView(button("Leave Wi-Fi Direct") { WifiDirect.leave(applicationContext) }, LinearLayout.LayoutParams(0, -2, 1f))
        }
        // Over Bluetooth this device answers only contacts that show who
        // they are first; connecting to someone new needs this, for a while.
        val row3 = LinearLayout(this).apply {
            addView(button("Let anyone nearby connect for 5 minutes") {
                val n = node ?: return@button
                Threading.background {
                    n.setDiscoverable(DISCOVERABLE_SECONDS)
                    say("* Bluetooth: anyone nearby can connect for 5 minutes, and learns who this device is")
                }
            }, LinearLayout.LayoutParams(0, -2, 1f))
        }
        log = TextView(this).apply {
            movementMethod = ScrollingMovementMethod()
            setTextIsSelectable(true)
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(color(R.color.text))
        }
        for (v in listOf(header, row1, target, row2, row3)) body.addView(v, matchWrap)
        body.addView(log, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        root.addView(bar, matchWrap)
        root.addView(body, LinearLayout.LayoutParams(MATCH_PARENT, 0, 1f))
        setContentView(root)
        fitSystemBars(root, bar, body)

        Threading.background {
            val n = Threnody.start(this)
            node = n
            val r = n.reachability()
            val internet = when {
                !r.enabled -> "off"
                else -> (if (r.online) "in the DHT" else "joining the DHT") +
                    "; " + (r.addresses.joinToString(", ").ifEmpty { "addresses unknown yet" }) +
                    (if (r.symmetric) "; symmetric NAT" else "")
            }
            runOnUiThread {
                header.text = "device  ${n.deviceFingerprint()}\naccount ${n.accountFingerprint()}\n" +
                    "listen  ${Threnody.listenAddr} (tcp + quic)\ninternet $internet\nkey     ${KeyVault.describe()}"
            }
        }
    }

    private fun dial(t: String) {
        val n = node ?: return
        // Testing: "keepalive <seconds>" sets the gap on standby holes.
        t.removePrefix("keepalive").trim().toUIntOrNull()?.takeIf { t.startsWith("keepalive") }?.let {
            n.setStandbyKeepalive(it)
            return say("* standby keepalive every $it s")
        }
        val i = t.removePrefix("ble").trim().toIntOrNull()
        val found = i?.let { seen.getOrNull(it - 1) } ?: return say("! no such Bluetooth device; scan first")
        Threading.background { Bluetooth.dial(n, found.first, found.second, null) }
    }

    override fun onRequestPermissionsResult(code: Int, perms: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, perms, results)
        // Starting listens and advertises with less than scanning needs
        // (on Android 10 and 11, without location).
        when {
            code == 2 && Bluetooth.canScan(this) -> scanBluetooth()
            code == 1 && Bluetooth.canListen(this) -> startBluetooth()
            else -> say("! Bluetooth permission denied")
        }
    }

    private fun startBluetooth() {
        val n = node ?: return
        if (Bluetooth.running) return say("* Bluetooth already on")
        Bluetooth.chosen(this)
        Threading.background { Bluetooth.start(applicationContext, n) }
    }

    private fun scanBluetooth() {
        val n = node ?: return
        Bluetooth.scanBlocked(this)?.let { say("! $it") }
        say("* scanning Bluetooth for 8s…")
        Bluetooth.scanOnce(this, n) { found ->
            seen = found
            if (found.isEmpty()) say("* no Threnody devices nearby")
            found.forEachIndexed { i, (d, psm) -> say("  ${i + 1}: psm $psm — dial with \"ble ${i + 1}\"") }
        }
    }

    private fun say(line: String) = Threnody.say(line)

    override fun onStart() {
        super.onStart()
        Threnody.started(persona = false)
        log.text = Threnody.watchLog { line -> runOnUiThread { log.append(line + "\n") } }
    }

    override fun onStop() {
        Threnody.stopped(persona = false)
        Threnody.watchLog(null)
        super.onStop()
    }

    override fun onDestroy() {
        super.onDestroy()
    }
}
