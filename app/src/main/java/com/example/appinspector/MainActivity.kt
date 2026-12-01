package com.example.appinspector

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.provider.Settings
import android.text.Editable
import android.text.TextWatcher
import android.widget.*

class MainActivity : Activity() {
    private data class Item(val label: String, val pkg: String)
    private var all = listOf<Item>()
    private var shown = listOf<Item>()
    private lateinit var list: ListView

    override fun onCreate(b: Bundle?) {
        super.onCreate(b)
        val root = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(24, 24, 24, 0) }
        val btn = Button(this).apply {
            text = "Cấp quyền Usage Access (để xem thời gian dùng & mạng)"
            setOnClickListener { startActivity(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) }
        }
        val search = EditText(this).apply { hint = "Tìm app theo tên / package" }
        list = ListView(this)
        root.addView(btn); root.addView(search); root.addView(list)
        setContentView(root)

        val pm = packageManager
        all = pm.getInstalledApplications(0)
            .map { Item(pm.getApplicationLabel(it).toString(), it.packageName) }
            .sortedBy { it.label.lowercase() }
        render(all)
        search.addTextChangedListener(object : TextWatcher {
            override fun afterTextChanged(s: Editable?) {
                val q = s.toString().lowercase()
                render(all.filter { it.label.lowercase().contains(q) || it.pkg.contains(q) })
            }
            override fun beforeTextChanged(a: CharSequence?, b: Int, c: Int, d: Int) {}
            override fun onTextChanged(a: CharSequence?, b: Int, c: Int, d: Int) {}
        })
        list.setOnItemClickListener { _, _, i, _ ->
            startActivity(Intent(this, DetailActivity::class.java).putExtra("pkg", shown[i].pkg))
        }
    }

    private fun render(items: List<Item>) {
        shown = items
        list.adapter = ArrayAdapter(this, android.R.layout.simple_list_item_1, items.map { "${it.label}\n${it.pkg}" })
    }
}
