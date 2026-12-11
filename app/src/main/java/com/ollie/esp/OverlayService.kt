package com.ollie.esp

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
        @Volatile private var drawingView: DetectionView? = null
        @Volatile private var srcW = 1
        @Volatile private var srcH = 1

        fun publish(boxes: FloatArray, width: Int, height: Int) {
            srcW = width
            srcH = height
            drawingView?.post { drawingView?.update(boxes) }
        }
    }

    private var wm: WindowManager? = null
    private var overlay: DetectionView? = null

    override fun onCreate() {
        super.onCreate()
        wm = getSystemService(WINDOW_SERVICE) as WindowManager
        overlay = DetectionView().also { drawingView = it }
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE or
                WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
            PixelFormat.TRANSLUCENT
        ).apply { gravity = Gravity.TOP or Gravity.START }
        wm?.addView(overlay, params)
    }

    inner class DetectionView : View(this) {
        private val boxPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.RED
            style = Paint.Style.STROKE
            strokeWidth = 3.5f
        }
        private val linePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            color = Color.RED
            style = Paint.Style.STROKE
            strokeWidth = 2f
        }
        private var boxes = FloatArray(0)

        fun update(values: FloatArray) { boxes = values; invalidate() }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            val sx = width.toFloat() / srcW.coerceAtLeast(1)
            val sy = height.toFloat() / srcH.coerceAtLeast(1)
            val originX = width / 2f
            val originY = height * 0.94f
            var i = 0
            while (i + 3 < boxes.size) {
                val x = boxes[i] * sx
                val y = boxes[i + 1] * sy
                val w = boxes[i + 2] * sx
                val h = boxes[i + 3] * sy
                canvas.drawRect(x, y, x + w, y + h, boxPaint)
                canvas.drawLine(originX, originY, x + w / 2f, y + h / 2f, linePaint)
                i += 4
            }
        }
    }

    override fun onDestroy() {
        drawingView = null
        overlay?.let { wm?.removeView(it) }
        overlay = null
        super.onDestroy()
    }
    override fun onBind(intent: Intent?) = null
}
