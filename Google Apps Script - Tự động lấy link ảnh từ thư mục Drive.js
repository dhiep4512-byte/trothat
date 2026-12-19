const TROTHAT_DRIVE_CONFIG = {
  SOURCE_FOLDER_COL: 23,
  OUTPUT_IMAGES_COL: 22,
  OVERWRITE_EXISTING: false,
  MAX_IMAGES_PER_ROOM: 15,
  BATCH_SIZE: 25,
  MAX_RUN_MS: 270000
};

function troThat_LayAnhToanBang() {
  const sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  const lastRow = sheet.getLastRow();
  if (lastRow < 2) return;
  tt_processRowsFast_(sheet, 2, lastRow);
}

function troThat_LayAnhDongDangChon() {
  const sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  const range = sheet.getActiveRange();
  if (!range) return;
  tt_processRowsFast_(sheet, Math.max(2, range.getRow()), range.getLastRow());
}

function troThat_ThemMenu() {
  SpreadsheetApp.getUi()
    .createMenu('🏠 TrọThật - Lấy Ảnh Drive')
    .addItem('⚡ Lấy link ảnh toàn bảng siêu tốc (Cột 23 → 22)', 'troThat_LayAnhToanBang')
    .addItem('⚡ Chỉ lấy dòng đang bôi đen', 'troThat_LayAnhDongDangChon')
    .addToUi();
}

function tt_processRowsFast_(sheet, startRow, endRow) {
  if (false) { DriveApp.getRootFolder(); }
  const ss = SpreadsheetApp.getActiveSpreadsheet();
  const startTime = Date.now();
  const token = ScriptApp.getOAuthToken();
  const numRows = endRow - startRow + 1;
  const sourceRange = sheet.getRange(startRow, TROTHAT_DRIVE_CONFIG.SOURCE_FOLDER_COL, numRows, 1);
  const values = sourceRange.getValues();
  const richValues = sourceRange.getRichTextValues();
  const formulas = sourceRange.getFormulas();
  const outputValues = sheet.getRange(startRow, TROTHAT_DRIVE_CONFIG.OUTPUT_IMAGES_COL, numRows, 1).getValues();

  const tasks = [];
  for (let i = 0; i < numRows; i++) {
    if (!TROTHAT_DRIVE_CONFIG.OVERWRITE_EXISTING && String(outputValues[i][0] || '').trim()) continue;
    let richUrl = '';
    const rich = richValues[i][0];
    if (rich) {
      richUrl = rich.getLinkUrl() || '';
      if (!richUrl) {
        const runs = rich.getRuns();
        for (let r = 0; r < runs.length; r++) if (runs[r].getLinkUrl()) { richUrl = runs[r].getLinkUrl(); break; }
      }
    }
    const folderId = tt_extractFolderId_(richUrl || formulas[i][0] || values[i][0] || '');
    if (folderId) tasks.push({ index: i, rowNum: startRow + i, folderId });
  }

  let doneCount = 0, dirtyRows = [];
  for (let b = 0; b < tasks.length; b += TROTHAT_DRIVE_CONFIG.BATCH_SIZE) {
    if (Date.now() - startTime > TROTHAT_DRIVE_CONFIG.MAX_RUN_MS) break;
    const batch = tasks.slice(b, b + TROTHAT_DRIVE_CONFIG.BATCH_SIZE);
    const responses = UrlFetchApp.fetchAll(batch.map(t => ({
      url: 'https://www.googleapis.com/drive/v3/files?q=' + encodeURIComponent(`'${t.folderId}' in parents and mimeType contains 'image/' and trashed = false`) + '&fields=files(id,name)&pageSize=50&supportsAllDrives=true&includeItemsFromAllDrives=true',
      method: 'get',
      headers: { Authorization: 'Bearer ' + token },
      muteHttpExceptions: true
    })));
    for (let j = 0; j < batch.length; j++) {
      if (responses[j].getResponseCode() !== 200) continue;
      const files = (JSON.parse(responses[j].getContentText()).files || []).sort((a, b) => String(a.name || '').localeCompare(String(b.name || ''), 'vi', { numeric: true }));
      if (!files.length) continue;
      outputValues[batch[j].index][0] = files.slice(0, TROTHAT_DRIVE_CONFIG.MAX_IMAGES_PER_ROOM).map(f => 'https://lh3.googleusercontent.com/d/' + f.id).join(' ');
      dirtyRows.push(batch[j].index);
      doneCount++;
    }
    if (dirtyRows.length >= 100) {
      sheet.getRange(startRow, TROTHAT_DRIVE_CONFIG.OUTPUT_IMAGES_COL, numRows, 1).setValues(outputValues);
      SpreadsheetApp.flush();
      dirtyRows = [];
    }
  }
  if (dirtyRows.length > 0) {
    sheet.getRange(startRow, TROTHAT_DRIVE_CONFIG.OUTPUT_IMAGES_COL, numRows, 1).setValues(outputValues);
    SpreadsheetApp.flush();
  }
  try { ss.toast(`Xong ${doneCount} phòng!`, 'TrọThật', 8); } catch (e) {}
}

function tt_extractFolderId_(text) {
  const m = String(text || '').match(/drive\.google\.com\/(?:drive\/(?:(?:u\/\d+|mobile)\/)*folders\/|open\?id=)([a-zA-Z0-9_-]{15,})/i);
  return m ? m[1] : '';
}