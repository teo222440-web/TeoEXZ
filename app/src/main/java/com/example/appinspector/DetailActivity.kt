package com.example.appinspector

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.widget.*

class DetailActivity : Activity() {
    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val pkg = intent.getStringExtra("pkg") ?: return finish()
        val tv = TextView(this).apply {
            typeface = android.graphics.Typeface.MONOSPACE
            textSize = 12f
            setPadding(24, 24, 24, 24)
            setTextIsSelectable(true)
            text = "Đang phân tích $pkg ..."
        }
        val open = Button(this).apply {
            text = "Mở cài đặt app"
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")))
            }
        }
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        root.addView(open)
        root.addView(ScrollView(this).apply { addView(tv) })
        setContentView(root)
        Thread {
            val r = try { Analyzer.report(this, pkg) } catch (e: Exception) { "Lỗi: $e" }
            runOnUiThread { tv.text = r }
        }.start()
    }
}
