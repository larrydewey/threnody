package org.threnody.app

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertisingSet
import android.bluetooth.le.AdvertisingSetCallback
import android.bluetooth.le.AdvertisingSetParameters
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelUuid
import java.util.UUID
import uniffi.threnody_ffi.ByteLink
import uniffi.threnody_ffi.ThrenodyNode

/**
 * Bluetooth LE transport (Appendix K), process-wide so it keeps working
 * under [ThrenodyService] with no Activity:
 *
 * - listens on an insecure L2CAP channel and advertises its PSM inside a
 *   private beacon (an extended advert, refreshed every minute);
 * - scans continuously and dials approved contacts it recognises;
 * - offers a one-off scan of every Threnody advert for manual connects.
 */
@Suppress("MissingPermission")
object Bluetooth {
    /** Must match `threnody_net::discovery::BLE_SERVICE_UUID`. */
    const val SERVICE = "7e9f0e1c-3b5a-4c7e-9d2a-5f1e8b6c4a01"
    private val uuid = ParcelUuid(UUID.fromString(SERVICE))
    private const val REFRESH_MS = 60_000L
    /** Must match `threnody_radio::ble::MAX_SDU` (crates/threnody-radio/src/ble.rs). */
    private const val MAX_SDU = 4096

    private val main = Handler(Looper.getMainLooper())
    @Volatile private var server: BluetoothServerSocket? = null
    /** The L2CAP channel we listen on, as the beacon gives it. */
    @Volatile private var psm = 0
    /** Waits before listening again after accepting fails, doubling up to the second. */
    private const val RELISTEN_MIN_MS = 2_000L
    private const val RELISTEN_MAX_MS = 60_000L

    val running get() = server != null

    /** Everything Bluetooth needs here, scanning included. */
    fun permitted(ctx: Context) = canScan(ctx)

    /** Enough to listen and advertise. */
    fun canListen(ctx: Context) = bluetoothPermissions(Build.VERSION.SDK_INT, scan = false).all { granted(ctx, it) }

    /** Enough to scan as well. */
    fun canScan(ctx: Context) = bluetoothPermissions(Build.VERSION.SDK_INT, scan = true).all { granted(ctx, it) }

    private fun granted(ctx: Context, p: String) = ctx.checkSelfPermission(p) == PackageManager.PERMISSION_GRANTED

    /**
     * Whether Bluetooth starts on its own with the app. From Android 12,
     * granting *Nearby devices* is the user's choice. Android 10 and 11 ask
     * nothing to listen and advertise, so there it starts on its own only
     * once the user has started it (*Start Bluetooth* in Diagnostics).
     */
    fun wanted(ctx: Context) =
        Build.VERSION.SDK_INT >= 31 || ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(CHOSEN, false)

    /** The user started Bluetooth: see [wanted]. */
    fun chosen(ctx: Context) {
        ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(CHOSEN, true).apply()
    }

    private const val PREFS = "bluetooth"
    private const val CHOSEN = "started_by_user"

    /** What to ask for to listen, advertise and scan, on this phone's Android. */
    val permissions: Array<String> get() = bluetoothPermissions(Build.VERSION.SDK_INT, scan = true).toTypedArray()

    /**
     * Android 10 and 11 report no BLE scan results while Location is off
     * in quick settings, whatever was granted. Null where that isn't so.
     */
    fun scanBlocked(ctx: Context): String? {
        if (Build.VERSION.SDK_INT >= 31) return null
        val lm = ctx.getSystemService(LocationManager::class.java) ?: return null
        return if (lm.isLocationEnabled) null
        else "Bluetooth scanning on Android 10 and 11 needs Location turned on (nothing is located)"
    }

    private fun adapter(ctx: Context): BluetoothAdapter? =
        ctx.getSystemService(BluetoothManager::class.java)?.adapter

    /** Starts listening, advertising and auto-dialing (idempotent). */
    @Synchronized
    fun start(ctx: Context, node: ThrenodyNode) {
        if (server != null) return
        if (!canListen(ctx)) return Threnody.say("! Bluetooth needs permission; tap Start Bluetooth")
        val adapter = adapter(ctx) ?: return Threnody.say("! no Bluetooth adapter")
        val s = try { adapter.listenUsingInsecureL2capChannel() }
            catch (e: Exception) { return Threnody.say("! L2CAP listen: ${e.message}") }
        server = s
        psm = s.psm
        Thread { accept(adapter, node, s) }.apply { isDaemon = true }.start()
        main.post { advertise(adapter, node) }
        if (canScan(ctx)) {
            scanBlocked(ctx)?.let { Threnody.say("* $it") }
            main.post { watch(adapter, node) }
        } else Threnody.say("* Bluetooth: not scanning (no permission); contacts can still reach us")
    }

    /**
     * Accepts links for as long as the process lives. When accepting fails
     * (Bluetooth turned off, say), listens again on a new channel after a
     * wait that grows while it keeps failing; the beacon's next refresh
     * carries the new channel.
     */
    private fun accept(adapter: BluetoothAdapter, node: ThrenodyNode, first: BluetoothServerSocket) {
        var s = first
        var wait = RELISTEN_MIN_MS
        while (true) {
            val sock = try {
                s.accept()
            } catch (e: Exception) {
                Threnody.say("! Bluetooth accept: ${e.message}; listening again in ${wait / 1000} s")
                try { s.close() } catch (_: Exception) {}
                Thread.sleep(wait)
                wait = minOf(wait * 2, RELISTEN_MAX_MS)
                try {
                    s = adapter.listenUsingInsecureL2capChannel()
                    server = s
                    psm = s.psm
                } catch (e: Exception) {
                    // Tried again after the next wait: accepting on the
                    // closed socket fails at once.
                    Threnody.say("! L2CAP listen: ${e.message}")
                }
                continue
            }
            wait = RELISTEN_MIN_MS
            attach(node, sock, outbound = false, expect = null)
        }
    }

    private fun advertise(adapter: BluetoothAdapter, node: ThrenodyNode) {
        val advertiser = adapter.bluetoothLeAdvertiser ?: return Threnody.say("! BLE advertising not supported")
        if (!adapter.isLeExtendedAdvertisingSupported) return Threnody.say("! no BLE extended advertising")
        val params = AdvertisingSetParameters.Builder()
            .setLegacyMode(false) // the beacon needs more than 31 bytes
            .setConnectable(true)
            .setScannable(false)
            // Every 250 ms at medium power rather than every 100 ms at high,
            // around the clock: a scanning phone still hears it within
            // seconds, at a fraction of the radio time.
            .setInterval(AdvertisingSetParameters.INTERVAL_MEDIUM)
            .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_MEDIUM)
            .build()
        fun data() = AdvertiseData.Builder()
            .addServiceData(uuid, node.bleBeacon(psm.toUShort()))
            .setIncludeDeviceName(false)
            .build()
        // Each refresh starts a new advertising set, then stops the old one,
        // rather than giving the old one new data: the stack gives every set
        // a random address of its own, so the address changes with the
        // beacon, not only every quarter of an hour or so.
        fun next(old: Pair<AdvertisingSet?, AdvertisingSetCallback>?) {
            advertiser.startAdvertisingSet(params, data(), null, null, null, object : AdvertisingSetCallback() {
                override fun onAdvertisingSetStarted(set: AdvertisingSet?, txPower: Int, status: Int) {
                    if (status != ADVERTISE_SUCCESS) {
                        Threnody.say("! Bluetooth advertise failed ($status)")
                        // The old set, if any, carries on with a new beacon
                        // until the next try.
                        if (old != null) {
                            old.first?.setAdvertisingData(data())
                            main.postDelayed({ next(old) }, REFRESH_MS)
                        }
                        return
                    }
                    if (old == null) Threnody.say("* Bluetooth: advertising, L2CAP psm $psm")
                    else advertiser.stopAdvertisingSet(old.second)
                    main.postDelayed({ next(set to this) }, REFRESH_MS)
                }
            })
        }
        next(null)
    }

    private fun settings(dark: Boolean) = ScanSettings.Builder()
        .setLegacy(false)
        .setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED)
        .setScanMode(if (dark) ScanSettings.SCAN_MODE_LOW_POWER else ScanSettings.SCAN_MODE_BALANCED)
        .build()

    /** The continuous scan's scanner and callback, once [watch] started it. */
    private var watching: Pair<android.bluetooth.le.BluetoothLeScanner, ScanCallback>? = null
    /** The screen is off: the continuous scan runs in low power. */
    @Volatile private var dark = false
    /** The scan mode the continuous scan last started with. */
    private var scanningDark = false
    /**
     * Android stops delivering results to an app that starts more than five
     * scans in 30 s, so a mode change waits for the screen to settle.
     */
    private const val RESCAN_AFTER_MS = 10_000L
    private val rescan = Runnable {
        val (scanner, cb) = watching ?: return@Runnable
        if (scanningDark == dark) return@Runnable
        try {
            scanner.stopScan(cb)
            scanningDark = dark
            scanner.startScan(listOf(filter()), settings(dark), cb)
        } catch (e: Exception) {
            Threnody.say("! Bluetooth rescan: ${e.message}")
        }
    }

    /** The screen went off or on: scan in low power while it is off. */
    fun screen(off: Boolean) {
        dark = off
        main.removeCallbacks(rescan)
        main.postDelayed(rescan, RESCAN_AFTER_MS)
    }

    private fun filter() = ScanFilter.Builder().setServiceData(uuid, ByteArray(0), ByteArray(0)).build()

    /** Scans for as long as the process lives, dialing recognised contacts. */
    private fun watch(adapter: BluetoothAdapter, node: ThrenodyNode) {
        val scanner = adapter.bluetoothLeScanner ?: return Threnody.say("! no Bluetooth scanner")
        val cb = object : ScanCallback() {
            override fun onScanResult(type: Int, r: ScanResult) {
                val data = r.scanRecord?.getServiceData(uuid) ?: return
                // Each advertiser is looked at at most once a second:
                // adverts repeat many times a second, and every look
                // tries each contact's key.
                val now = android.os.SystemClock.elapsedRealtime()
                val address = r.device.address
                synchronized(lastHeard) {
                    val last = lastHeard[address]
                    if (last != null && now - last < HEARD_EVERY_MS) return
                    if (lastHeard.size >= MAX_HEARD) lastHeard.entries.removeAll { now - it.value >= HEARD_EVERY_MS }
                    // Still full (many advertisers at once, or adverts from
                    // ever new addresses): the one looked at longest ago
                    // makes room, so a contact is never shut out.
                    if (lastHeard.size >= MAX_HEARD) lastHeard.entries.minByOrNull { it.value }?.let { lastHeard.remove(it.key) }
                    lastHeard[address] = now
                }
                val dial = node.bleHeard(data, address) ?: return
                // One dial per contact and address at a time: a beacon
                // copied to another address doesn't hold back the
                // contact's own.
                val key = "${dial.peer}|$address"
                // A dial not made doesn't count against the contact's
                // back-off.
                val skipped = { runCatching { node.bleDialSkipped(dial.peer, address) } }
                if (!inFlight.add(key)) {
                    skipped()
                    return
                }
                Threnody.say("* heard ${Threnody.short(dial.peer)} over Bluetooth; connecting")
                try {
                    dials.execute {
                        try {
                            dial(node, r.device, dial.psm.toInt(), dial.peer)
                        } finally {
                            inFlight.remove(key)
                        }
                    }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                    inFlight.remove(key)
                    skipped()
                }
            }
            override fun onScanFailed(code: Int) = Threnody.say("! Bluetooth scan failed ($code)")
        }
        scanningDark = dark
        scanner.startScan(listOf(filter()), settings(dark), cb)
        watching = scanner to cb
    }

    /** Lists every Threnody advert heard for 8 seconds (for manual connects). */
    fun scanOnce(ctx: Context, node: ThrenodyNode, done: (List<Pair<BluetoothDevice, Int>>) -> Unit) {
        val scanner = adapter(ctx)?.bluetoothLeScanner ?: return Threnody.say("! no Bluetooth scanner")
        val found = LinkedHashMap<String, Pair<BluetoothDevice, Int>>()
        val cb = object : ScanCallback() {
            override fun onScanResult(type: Int, r: ScanResult) {
                val data = r.scanRecord?.getServiceData(uuid) ?: return
                val psm = node.bleAdvertPsm(data) ?: return
                found[r.device.address] = r.device to psm.toInt()
            }
        }
        val fast = ScanSettings.Builder()
            .setLegacy(false)
            .setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED)
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .build()
        scanner.startScan(listOf(filter()), fast, cb)
        main.postDelayed({
            scanner.stopScan(cb)
            done(found.values.toList())
        }, 8000)
    }

    /** Each advertiser's adverts are looked at this often at most. */
    private const val HEARD_EVERY_MS = 1_000L
    /** Advertisers remembered for that, at most (the oldest go first). */
    private const val MAX_HEARD = 256
    private val lastHeard = HashMap<String, Long>()
    /** Contacts being dialed now (see [watch]). */
    private val inFlight: MutableSet<String> = java.util.concurrent.ConcurrentHashMap.newKeySet()
    /**
     * Automatic dials run here, two at a time, apart from the app's other
     * I/O: an L2CAP connect can hang, and must not hold up anything else.
     */
    private val dials = java.util.concurrent.ThreadPoolExecutor(
        2, 2, 30, java.util.concurrent.TimeUnit.SECONDS,
        java.util.concurrent.ArrayBlockingQueue(16),
    ) { r -> Thread(r, "bt-dial").apply { isDaemon = true } }.apply { allowCoreThreadTimeOut(true) }
    /** A connect not done by then is given up (its socket closed). */
    private const val CONNECT_TIMEOUT_MS = 10_000L

    /**
     * Opens an L2CAP channel and starts a session, pinning `expect` if
     * given. LE connection setup fails transiently (HCI 0x3e) often enough
     * that a few attempts are worth making. Each attempt that hasn't
     * connected after [CONNECT_TIMEOUT_MS] is ended by closing its socket.
     */
    fun dial(node: ThrenodyNode, device: BluetoothDevice, psm: Int, expect: String?) {
        Threnody.say("* dialing over Bluetooth, psm $psm…")
        for (attempt in 1..3) {
            try {
                val sock = device.createInsecureL2capChannel(psm)
                val watchdog = Threading.scheduleOnce(CONNECT_TIMEOUT_MS, java.util.concurrent.TimeUnit.MILLISECONDS) {
                    try { sock.close() } catch (_: Exception) {}
                }
                try {
                    sock.connect()
                } finally {
                    watchdog.cancel(false)
                }
                attach(node, sock, outbound = true, expect = expect)
                return
            } catch (e: Exception) {
                if (attempt == 3) Threnody.say("! Bluetooth dial: ${e.message}")
                else Thread.sleep(500)
            }
        }
    }

    /** Bridges one Bluetooth socket into the node. */
    private fun attach(node: ThrenodyNode, sock: BluetoothSocket, outbound: Boolean, expect: String?) {
        val out = sock.outputStream
        // BluetoothSocket truncates L2CAP writes larger than one packet
        // (dropping the rest), and Android stalls on large SDUs, so write
        // pieces of at most one packet and MAX_SDU bytes.
        val packet = minOf(sock.maxTransmitPacketSize.takeIf { it > 0 } ?: 23, MAX_SDU)
        val link = object : ByteLink {
            override fun send(data: ByteArray): Boolean = try {
                var off = 0
                while (off < data.size) {
                    val n = minOf(packet, data.size - off)
                    out.write(data, off, n)
                    off += n
                }
                out.flush()
                true
            } catch (e: Exception) { false }
            override fun disconnect() { try { sock.close() } catch (_: Exception) {} }
        }
        val handle = try {
            node.attachLink(link, outbound, "ble", sock.remoteDevice.address, expect)
        } catch (e: Exception) {
            sock.close()
            return Threnody.say("! Bluetooth attach: ${e.message}")
        }
        Thread {
            // Reads return whole L2CAP SDUs, which can be up to 65535 bytes
            // whatever maxReceivePacketSize says; a smaller buffer stalls.
            val buf = ByteArray(65536)
            try {
                val input = sock.inputStream
                while (true) {
                    val n = input.read(buf)
                    if (n < 0) break
                    handle.receive(buf.copyOf(n))
                }
            } catch (_: Exception) {
            } finally {
                handle.closed()
            }
        }.apply { isDaemon = true }.start()
    }
}

/**
 * The permissions Bluetooth LE needs on Android [sdk]: to listen and
 * advertise, and with [scan] to scan too. Android 12 and later have their
 * own (BLUETOOTH_SCAN declared never to locate). Android 10 and 11 have
 * BLUETOOTH and BLUETOOTH_ADMIN, granted at install, and scanning needs
 * ACCESS_FINE_LOCATION, so only there is location asked for, and only to
 * scan.
 */
fun bluetoothPermissions(sdk: Int, scan: Boolean): List<String> = if (sdk >= 31) {
    listOfNotNull(
        Manifest.permission.BLUETOOTH_CONNECT,
        Manifest.permission.BLUETOOTH_ADVERTISE,
        Manifest.permission.BLUETOOTH_SCAN.takeIf { scan },
    )
} else {
    @Suppress("DEPRECATION")
    listOfNotNull(
        Manifest.permission.BLUETOOTH,
        Manifest.permission.BLUETOOTH_ADMIN,
        Manifest.permission.ACCESS_FINE_LOCATION.takeIf { scan },
    )
}
