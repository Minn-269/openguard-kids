/**
 * FILE: ogk-server/web/static/js/charts.js
 * PHỤ TRÁCH: Sinh viên 4 - Tuần 4
 * MỤC TIÊU: Gọi API `/reports/{device_id}/summary` và vẽ biểu đồ trực quan.
 */

async function loadUsageCharts(deviceId) {
    // TODO [SV4 - Tuần 4]:
    // 1. Dùng fetch(`/reports/${deviceId}/summary`) để lấy dữ liệu JSON từ Server.
    // 2. Sử dụng Chart.js (nhúng qua CDN hoặc file tĩnh) để vẽ:
    //    - Biểu đồ cột (Bar Chart): Số phút sử dụng máy mỗi ngày trong tuần.
    //    - Biểu đồ tròn/ngang (Doughnut/Horizontal Bar): Top ứng dụng và tên miền bị chặn.
    console.log("TODO: SV4 vẽ biểu đồ cho thiết bị ID =", deviceId);
}
