package com.ollie.esp

object NativeBridge {
    init { System.loadLibrary("native-lib") }

    /**
     * Input is tightly packed or row-strided RGBA_8888 data.
     * Output is a flat float array: x,y,w,h repeated for each candidate.
     */
    @JvmStatic external fun detectHealthBars(
        rgba: ByteArray, width: Int, height: Int, rowStride: Int
    ): FloatArray
}
