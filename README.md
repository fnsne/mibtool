# mibtool

離線查詢本機 `Mibs` / `organizedMibs` 的 Go CLI。

## 功能

- `build`: 掃描 MIB 檔案並建立本機索引
- `oid`: 輸入十進位完整 OID，找出最接近的 MIB 定義、名稱與檔案位置
- `suggest`: 輸入功能描述，列出建議 OID、名稱與檔案位置
- `stats`: 查看索引統計

## 用法

```bash
cd /mnt/c/jack/03\ Resource/mibtool
go run . build
go run . build --source ../organizedMibs
go run . build --source ../Mibs --source ../organizedMibs
go run . oid 1.3.6.1.4.1.12356.106.1.2.1.1.0
go run . suggest "FortiSwitch 序號"
go run . suggest "查 PoE 狀態"
```

預設會掃描：

- `../Mibs`
- `../organizedMibs`

`build` 也可以用 flag 指定來源資料夾：

- `--source <dir>`：可重複指定，也可用逗號分隔

建置時會顯示掃描進度、目前解析中的檔案，以及已完成檔案數量，方便確認程序仍在執行。

索引預設輸出到 SQLite 檔案：

- `./mib-index.db`
