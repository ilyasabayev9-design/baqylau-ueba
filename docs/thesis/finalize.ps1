# Доводка пояснительной записки в Microsoft Word (нужен установленный Word).
#   1) формулы ⟦EQ⟧…⟦/EQ⟧ в линейной записи превращаются в формулы Word (OMML);
#   2) обновляются поля PAGEREF — номера страниц в содержании;
#   3) в аннотации подставляется число страниц;
#   4) документ сохраняется и экспортируется в PDF.
# Запуск: powershell -ExecutionPolicy Bypass -File docs\thesis\finalize.ps1
param(
    [string]$Docx = (Join-Path $PSScriptRoot "Diploma_UEBA.docx"),
    [string]$Pdf = (Join-Path $PSScriptRoot "Diploma_UEBA.pdf")
)
$ErrorActionPreference = "Stop"
$open = [string][char]0x27E6 + "EQ" + [char]0x27E7
$close = [string][char]0x27E6 + "/EQ" + [char]0x27E7

function Plural([int]$n, [string]$one, [string]$few, [string]$many) {
    if ($n % 10 -eq 1 -and $n % 100 -ne 11) { return "$n $one" }
    if ($n % 10 -ge 2 -and $n % 10 -le 4 -and -not ($n % 100 -ge 12 -and $n % 100 -le 14)) { return "$n $few" }
    return "$n $many"
}

function ReplaceAll($doc, [string]$what, [string]$with) {
    $find = $doc.Content.Find
    $find.ClearFormatting()
    $find.Replacement.ClearFormatting()
    [void]$find.Execute($what, $true, $false, $false, $false, $false, $true, 1, $false, $with, 2)
}

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0
try {
    $doc = $word.Documents.Open($Docx)
    $count = 0
    while ($true) {
        $content = $doc.Content
        $find = $content.Find
        $find.ClearFormatting()
        if (-not $find.Execute($open)) { break }
        $start = $content.Start
        $tail = $doc.Range($start, [Math]::Min($start + 400, $doc.Content.End))
        $idx = $tail.Text.IndexOf($close)
        if ($idx -lt 0) { throw "нет закрывающей метки формулы" }
        $formula = $tail.Text.Substring($open.Length, $idx - $open.Length)
        $whole = $doc.Range($start, $start + $idx + $close.Length)
        $whole.Text = $formula
        $eq = $doc.Range($start, $start + $formula.Length)
        $eq.Font.Italic = $false
        [void]$doc.OMaths.Add($eq)
        $math = $eq.OMaths.Item(1)
        $math.Type = 0          # wdOMathDisplay
        $math.BuildUp()
        $count++
    }
    Write-Output "formulas: $count"

    $doc.Repaginate()
    [void]$doc.Fields.Update()
    $doc.Repaginate()
    $pages = $doc.ComputeStatistics(2)
    ReplaceAll $doc ([string][char]0xA7 + "PAGES_RU" + [char]0xA7) (Plural $pages "страницу" "страницы" "страниц")
    ReplaceAll $doc ([string][char]0xA7 + "PAGES" + [char]0xA7) ([string]$pages)
    [void]$doc.Fields.Update()
    $doc.Save()
    $doc.ExportAsFixedFormat($Pdf, 17)
    Write-Output "pages: $pages"
    $doc.Close()
}
finally {
    $word.Quit()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($word)
}
