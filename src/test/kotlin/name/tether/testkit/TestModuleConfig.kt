package name.tether.testkit

import name.tether.TetherModuleConfig
import name.tether.TetherResponders
import name.tether.TetherRouteMode

fun testModuleConfig(
    mode: TetherRouteMode,
    responders: TetherResponders,
): TetherModuleConfig {
    return TetherModuleConfig(
        isDev = true,
        routeMode = mode,
        responders = responders,
    )
}
