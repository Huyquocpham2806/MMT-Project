// CONTRACT v0.1 defines routes, but not these wire schemas.
// Huy must confirm them before replacing these adapters. No production mock data.
export function decodeReport() {
  throw new Error('Cần Huy chốt JSON báo cáo/today và nối decodeReport. Chưa có số liệu để hiển thị.');
}

export function decodeRequests() {
  throw new Error('Cần Huy chốt JSON danh sách yêu cầu và nối decodeRequests.');
}

export function encodeResponse() {
  throw new Error('Cần Huy chốt body phản hồi yêu cầu trước khi gửi. Chưa gửi phản hồi.');
}
