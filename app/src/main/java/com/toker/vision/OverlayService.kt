package com.toker.vision

import android.app.Service
import android.content.Intent
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PixelFormat
import android.os.IBinder
import android.view.Gravity
import android.view.View
import android.view.WindowManager

class OverlayService : Service() {
    companion object {
        @Volatile private var overlay: DetectionView? = null
        @Volatile private var sourceWidth = 1
        @Volatile private var sourceHeight = 1
        fun updateBoxes(values: FloatArray, width: Int, height: Int) {
            sourceWidth = width; sourceHeight = height
            overlay?.post { overlay?.setDetections(values) }
        }
    }

    private var windowManager: WindowManager? = null
    private var view: DetectionView? = null

    override fun onCreate() {
        super.onCreate()
        windowManager = getSystemService(WINDOW_SERVICE) as WindowManager
        view = DetectionView().also { overlay = it }
        val type = WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            type,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or
                WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START }
        windowManager?.addView(view, params)
    }

    inner class DetectionView : View(this) {
        private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.RED; style = Paint.Style.STROKE; strokeWidth = 4f
        }
        private var detections = FloatArray(0)
        fun setDetections(values: FloatArray) { detections = values; invalidate() }
        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val sx = width.toFloat() / sourceWidth
            val sy = height.toFloat() / sourceHeight
            var i = 0
            while (i + 3 < detections.size) {
                val x = detections[i] * sx
                val y = detections[i + 1] * sy
                val w = detections[i + 2] * sx
                val h = detections[i + 3] * sy
                canvas.drawRect(x, y, x + w, y + h, paint)
                canvas.drawLine(x + w / 2, y + h, width / 2f, height / 2f, paint)
                i += 4
            }
        }
    }

    override fun onDestroy() {
        overlay = null
        view?.let { windowManager?.removeView(it) }
        view = null
        super.onDestroy()
    }
    override fun onBind(intent: Intent?): IBinder? = null
}
