"use strict";

const pingButton = document.getElementById("ping-button");
const pingStatus = document.getElementById("ping-status");
const pingLog = document.getElementById("ping-log");

pingButton.addEventListener("click", async () => {
  pingButton.disabled = true;
  pingStatus.textContent = "Đang kết nối…";

  try {
    const response = await fetch("/ping", { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    const message = "[L0][web] Ping máy chủ thành công";
    console.info(message);
    pingLog.textContent = message;
    pingStatus.textContent = "Máy chủ đã phản hồi.";
  } catch (error) {
    const message = `[L0][web] Ping máy chủ thất bại: ${error.message}`;
    console.error(message);
    pingLog.textContent = message;
    pingStatus.textContent = "Chưa kết nối được với máy chủ.";
  } finally {
    pingButton.disabled = false;
  }
});
