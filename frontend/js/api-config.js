const localApiBaseUrl = "http://127.0.0.1:8080";
const hostname = window.location.hostname.toLowerCase();
const useSameOriginApi = window.location.port === "8080" ||
    hostname.endsWith(".devtunnels.ms") ||
    hostname.endsWith(".onrender.com");

window.DAYFLOW_API_BASE_URL = useSameOriginApi
    ? window.location.origin
    : localApiBaseUrl;
