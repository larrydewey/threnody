package org.threnody.app

import android.Manifest
import org.junit.Assert.assertEquals
import org.junit.Test

@Suppress("DEPRECATION")
class BluetoothTest {
    @Test
    fun android12AndLaterAskForTheirOwnAndNeverLocation() {
        for (sdk in listOf(31, 33, 36)) {
            assertEquals(
                listOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE),
                bluetoothPermissions(sdk, scan = false),
            )
            assertEquals(
                listOf(
                    Manifest.permission.BLUETOOTH_CONNECT,
                    Manifest.permission.BLUETOOTH_ADVERTISE,
                    Manifest.permission.BLUETOOTH_SCAN,
                ),
                bluetoothPermissions(sdk, scan = true),
            )
        }
    }

    @Test
    fun android10And11UseTheOldOnesAndLocationOnlyToScan() {
        for (sdk in listOf(29, 30)) {
            assertEquals(
                listOf(Manifest.permission.BLUETOOTH, Manifest.permission.BLUETOOTH_ADMIN),
                bluetoothPermissions(sdk, scan = false),
            )
            assertEquals(
                listOf(
                    Manifest.permission.BLUETOOTH,
                    Manifest.permission.BLUETOOTH_ADMIN,
                    Manifest.permission.ACCESS_FINE_LOCATION,
                ),
                bluetoothPermissions(sdk, scan = true),
            )
        }
    }
}
