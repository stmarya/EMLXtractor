function doPost(e) {
  var ss = SpreadsheetApp.getActiveSpreadsheet();
  var payload = JSON.parse(e.postData.contents);

  // 1. Tulis ke tab Parsed_Emails
  var emailSheet = ss.getSheetByName("Parsed_Emails") || ss.insertSheet("Parsed_Emails");
  if (emailSheet.getLastRow() === 0) {
    emailSheet.appendRow([
      "Scan_Timestamp", "File_Name", "Date_Header", "Subject",
      "From_Address", "From_Domain", "Return_Path_Domain", "DKIM_Domains",
      "Detected_Providers", "Origin_Relay_IP", "All_Public_IPs",
      "Body_URLs", "URL_Domains", "Decoded_Base64_Payloads",
      "Attachment_Hashes_SHA256", "Anomalies_Detected", "Anomaly_Count"
    ]);
  }

  payload.emails.forEach(function(row) {
    emailSheet.appendRow([
      payload.scan_timestamp,
      row.file_name,
      row.date,
      row.subject,
      row.from_address,
      row.from_domain,
      row.return_path_domain,
      row.dkim_domains,
      row.detected_providers,
      row.origin_relay_ip,
      row.all_public_ips,
      row.body_urls,
      row.url_domains,
      row.decoded_base64_payloads,
      row.attachment_hashes,
      row.anomalies,
      row.anomaly_count
    ]);
  });

  // 2. Tulis ke tab Pattern_Summary
  var patternSheet = ss.getSheetByName("Pattern_Summary") || ss.insertSheet("Pattern_Summary");
  if (patternSheet.getLastRow() === 0) {
    patternSheet.appendRow([
      "Scan_Timestamp", "Pattern_Category", "Pattern_Key", "Match_Count", "Affected_Files"
    ]);
  }

  payload.patterns.forEach(function(p) {
    patternSheet.appendRow([
      payload.scan_timestamp,
      p.category,
      p.key,
      p.count,
      p.files
    ]);
  });

  return ContentService.createTextOutput(
    JSON.stringify({ status: "success", rows_inserted: payload.emails.length })
  ).setMimeType(ContentService.MimeType.JSON);
}