/* QR Shield v2 — Interactive 3D, Camera QR, Tabs & CSP-safe Client Controller */

(function () {
  "use strict";

  const reducedMotion =
    window.matchMedia &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  // 1. Mobile sidebar drawer
  const sidebar = document.getElementById("appSidebar");
  const navToggle = document.getElementById("navToggle");
  const sidebarClose = document.getElementById("sidebarClose");
  const backdrop = document.getElementById("sidebarBackdrop");

  function openSidebar() {
    if (!sidebar) return;
    sidebar.classList.add("open");
    if (backdrop) backdrop.classList.remove("hidden");
    if (navToggle) navToggle.setAttribute("aria-expanded", "true");
  }

  function closeSidebar() {
    if (!sidebar) return;
    sidebar.classList.remove("open");
    if (backdrop) backdrop.classList.add("hidden");
    if (navToggle) navToggle.setAttribute("aria-expanded", "false");
  }

  if (navToggle) navToggle.addEventListener("click", openSidebar);
  if (sidebarClose) sidebarClose.addEventListener("click", closeSidebar);
  if (backdrop) backdrop.addEventListener("click", closeSidebar);

  // 2. Subtle mouse-responsive parallax on 3D cards
  if (!reducedMotion) {
    const parallaxCards = document.querySelectorAll(".parallax-card");
    parallaxCards.forEach(function (card) {
      card.addEventListener("mousemove", function (event) {
        const rect = card.getBoundingClientRect();
        const x = (event.clientX - rect.left) / rect.width - 0.5;
        const y = (event.clientY - rect.top) / rect.height - 0.5;
        card.style.transform =
          "perspective(900px) rotateX(" +
          (-y * 2.5).toFixed(2) +
          "deg) rotateY(" +
          (x * 2.5).toFixed(2) +
          "deg)";
      });
      card.addEventListener("mouseleave", function () {
        card.style.transform = "";
      });
    });
  }

  // 3. Interactive 3D Threat Telemetry Globe (HTML5 Canvas)
  const globeCanvas = document.getElementById("threatGlobeCanvas");
  if (globeCanvas && globeCanvas.getContext) {
    const ctx = globeCanvas.getContext("2d");
    const width = globeCanvas.width;
    const height = globeCanvas.height;
    const cx = width / 2;
    const cy = height / 2;
    const radius = Math.min(width, height) * 0.39;

    let rotY = 0.4;
    let rotX = 0.28;
    let isDragging = false;
    let lastX = 0;

    // Static telemetry coordinates (lat/lon in radians)
    const nodes = [
      { lat: 0.65, lon: -1.3, color: "#00d4ff" },
      { lat: 0.85, lon: 0.2, color: "#3b82f6" },
      { lat: 0.35, lon: 1.35, color: "#8b5cf6" },
      { lat: -0.45, lon: -0.8, color: "#10b981" },
      { lat: 0.52, lon: 2.3, color: "#f59e0b" },
      { lat: -0.35, lon: 2.5, color: "#00d4ff" },
    ];

    function projectPoint(lat, lon, rY, rX) {
      const x0 = Math.cos(lat) * Math.sin(lon + rY);
      const y0 = Math.sin(lat);
      const z0 = Math.cos(lat) * Math.cos(lon + rY);

      const y1 = y0 * Math.cos(rX) - z0 * Math.sin(rX);
      const z1 = y0 * Math.sin(rX) + z0 * Math.cos(rX);
      return {
        x: cx + x0 * radius,
        y: cy - y1 * radius,
        z: z1,
      };
    }

    function drawGlobe() {
      ctx.clearRect(0, 0, width, height);

      // Outer atmospheric glow
      const grad = ctx.createRadialGradient(cx, cy, radius * 0.2, cx, cy, radius * 1.15);
      grad.addColorStop(0, "rgba(0, 212, 255, 0.14)");
      grad.addColorStop(1, "rgba(5, 9, 20, 0)");
      ctx.fillStyle = grad;
      ctx.beginPath();
      ctx.arc(cx, cy, radius * 1.15, 0, Math.PI * 2);
      ctx.fill();

      // Sphere outline
      ctx.strokeStyle = "rgba(0, 212, 255, 0.32)";
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(cx, cy, radius, 0, Math.PI * 2);
      ctx.stroke();

      // Latitude rings
      ctx.strokeStyle = "rgba(56, 189, 248, 0.16)";
      ctx.lineWidth = 0.8;
      [-0.7, -0.35, 0, 0.35, 0.7].forEach(function (lat) {
        ctx.beginPath();
        for (let i = 0; i <= 36; i++) {
          const lon = (i / 36) * Math.PI * 2;
          const p = projectPoint(lat, lon, rotY, rotX);
          if (i === 0) ctx.moveTo(p.x, p.y);
          else ctx.lineTo(p.x, p.y);
        }
        ctx.stroke();
      });

      // Longitude meridians
      for (let m = 0; m < 6; m++) {
        const lon = (m / 6) * Math.PI;
        ctx.beginPath();
        for (let i = 0; i <= 36; i++) {
          const lat = -Math.PI / 2 + (i / 36) * Math.PI * 2;
          const p = projectPoint(lat, lon, rotY, rotX);
          if (i === 0) ctx.moveTo(p.x, p.y);
          else ctx.lineTo(p.x, p.y);
        }
        ctx.stroke();
      }

      // Telemetry nodes
      nodes.forEach(function (node) {
        const p = projectPoint(node.lat, node.lon, rotY, rotX);
        if (p.z > -0.15) {
          ctx.fillStyle = node.color;
          ctx.beginPath();
          ctx.arc(p.x, p.y, p.z > 0.2 ? 3.5 : 2.2, 0, Math.PI * 2);
          ctx.fill();
        }
      });

      if (!reducedMotion && !isDragging) {
        rotY += 0.008;
        window.requestAnimationFrame(drawGlobe);
      }
    }

    globeCanvas.addEventListener("mousedown", function (e) {
      isDragging = true;
      lastX = e.clientX;
    });
    window.addEventListener("mouseup", function () {
      if (isDragging) {
        isDragging = false;
        if (!reducedMotion) window.requestAnimationFrame(drawGlobe);
      }
    });
    window.addEventListener("mousemove", function (e) {
      if (!isDragging) return;
      const dx = e.clientX - lastX;
      lastX = e.clientX;
      rotY += dx * 0.01;
      drawGlobe();
    });

    drawGlobe();
  }

  // 4. Scanner mode tabs (Upload vs Camera)
  const modeTabs = document.querySelectorAll("[data-mode-tab]");
  const uploadPanel = document.getElementById("modePanelUpload");
  const cameraPanel = document.getElementById("modePanelCamera");

  function setScannerMode(mode) {
    modeTabs.forEach(function (btn) {
      const active = btn.getAttribute("data-mode-tab") === mode;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", String(active));
    });
    if (uploadPanel && cameraPanel) {
      uploadPanel.classList.toggle("hidden", mode !== "upload");
      cameraPanel.classList.toggle("hidden", mode !== "camera");
    }
    if (mode !== "camera") stopCamera();
  }

  modeTabs.forEach(function (btn) {
    btn.addEventListener("click", function () {
      setScannerMode(btn.getAttribute("data-mode-tab"));
    });
  });

  // 5. QR File Upload Dropzone & Progress
  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("qrImageInput");
  const dropzoneEmpty = document.getElementById("dropzoneEmpty");
  const dropzonePreview = document.getElementById("dropzonePreview");
  const previewImg = document.getElementById("previewImg");
  const previewFilename = document.getElementById("previewFilename");
  const previewFilesize = document.getElementById("previewFilesize");
  const clearFileBtn = document.getElementById("clearFileBtn");
  const clientError = document.getElementById("clientError");
  const scanForm = document.getElementById("scanForm");
  const scanSubmitBtn = document.getElementById("scanSubmitBtn");
  const scanProgress = document.getElementById("scanProgress");

  const ALLOWED_EXT = [".png", ".jpg", ".jpeg"];
  const MAX_BYTES = 5 * 1024 * 1024;
  let currentObjectUrl = null;

  function showClientError(msg) {
    if (!clientError) return;
    clientError.textContent = msg;
    clientError.classList.remove("hidden");
  }

  function clearClientError() {
    if (!clientError) return;
    clientError.textContent = "";
    clientError.classList.add("hidden");
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function resetPreview() {
    if (currentObjectUrl) {
      URL.revokeObjectURL(currentObjectUrl);
      currentObjectUrl = null;
    }
    if (fileInput) fileInput.value = "";
    if (previewImg) previewImg.removeAttribute("src");
    if (dropzonePreview) dropzonePreview.classList.add("hidden");
    if (dropzoneEmpty) dropzoneEmpty.classList.remove("hidden");
  }

  function handleSelectedFile(file) {
    clearClientError();
    if (!file) {
      resetPreview();
      return;
    }
    const lowerName = (file.name || "").toLowerCase();
    const hasValidExt = ALLOWED_EXT.some(function (ext) {
      return lowerName.endsWith(ext);
    });
    if (!hasValidExt) {
      resetPreview();
      showClientError("Unsupported file type. Please choose a PNG, JPG, or JPEG image.");
      return;
    }
    if (file.size > MAX_BYTES) {
      resetPreview();
      showClientError("File exceeds the 5 MB upload size limit.");
      return;
    }
    if (currentObjectUrl) URL.revokeObjectURL(currentObjectUrl);
    currentObjectUrl = URL.createObjectURL(file);
    if (previewImg) previewImg.src = currentObjectUrl;
    if (previewFilename) previewFilename.textContent = file.name;
    if (previewFilesize) previewFilesize.textContent = formatBytes(file.size);
    if (dropzoneEmpty) dropzoneEmpty.classList.add("hidden");
    if (dropzonePreview) dropzonePreview.classList.remove("hidden");
  }

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", function (event) {
      if (event.target === clearFileBtn) return;
      fileInput.click();
    });
    dropzone.addEventListener("keydown", function (event) {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        fileInput.click();
      }
    });
    fileInput.addEventListener("change", function () {
      const file = fileInput.files && fileInput.files[0];
      handleSelectedFile(file);
    });
    dropzone.addEventListener("dragover", function (event) {
      event.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", function () {
      dropzone.classList.remove("dragover");
    });
    dropzone.addEventListener("drop", function (event) {
      event.preventDefault();
      dropzone.classList.remove("dragover");
      const files = event.dataTransfer && event.dataTransfer.files;
      if (files && files.length > 0) {
        const dt = new DataTransfer();
        dt.items.add(files[0]);
        fileInput.files = dt.files;
        handleSelectedFile(files[0]);
      }
    });
  }

  if (clearFileBtn) {
    clearFileBtn.addEventListener("click", function (event) {
      event.stopPropagation();
      clearClientError();
      resetPreview();
    });
  }

  if (scanForm && scanSubmitBtn) {
    scanForm.addEventListener("submit", function (event) {
      if (!fileInput || !fileInput.files || fileInput.files.length === 0) {
        event.preventDefault();
        showClientError("Please select a QR code image before scanning.");
        return;
      }
      scanSubmitBtn.disabled = true;
      scanSubmitBtn.textContent = "Investigating QR...";
      if (scanProgress) scanProgress.classList.remove("hidden");
    });
  }

  // Investigate form progress state
  const investigateForm = document.getElementById("investigateForm");
  const investigateBtn = document.getElementById("investigateBtn");
  const investigateProgress = document.getElementById("investigateProgress");
  if (investigateForm && investigateBtn) {
    investigateForm.addEventListener("submit", function () {
      investigateBtn.disabled = true;
      investigateBtn.textContent = "Running Threat Checks...";
      if (investigateProgress) investigateProgress.classList.remove("hidden");
    });
  }

  // 6. Camera-Based QR Scanner (never auto-opens decoded URLs)
  const videoEl = document.getElementById("cameraVideo");
  const camCanvas = document.getElementById("cameraCanvas");
  const startCamBtn = document.getElementById("startCameraBtn");
  const stopCamBtn = document.getElementById("stopCameraBtn");
  const camStatus = document.getElementById("cameraStatus");
  const camDecodedBox = document.getElementById("cameraDecodedBox");
  const camDecodedText = document.getElementById("cameraDecodedText");
  const investigateCamBtn = document.getElementById("investigateCameraBtn");
  const rescanCamBtn = document.getElementById("rescanCameraBtn");

  let mediaStream = null;
  let camInterval = null;
  let camBusy = false;
  let lastDecodedPayload = "";

  function stopCamera() {
    if (camInterval) {
      window.clearInterval(camInterval);
      camInterval = null;
    }
    if (mediaStream) {
      mediaStream.getTracks().forEach(function (t) {
        t.stop();
      });
      mediaStream = null;
    }
    if (videoEl) videoEl.srcObject = null;
    if (startCamBtn) startCamBtn.classList.remove("hidden");
    if (stopCamBtn) stopCamBtn.classList.add("hidden");
    if (camStatus) camStatus.textContent = "Camera stopped.";
  }

  function captureAndDecodeFrame() {
    if (!mediaStream || !videoEl || !camCanvas || camBusy || videoEl.readyState < 2) return;
    camBusy = true;
    camCanvas.width = videoEl.videoWidth || 640;
    camCanvas.height = videoEl.videoHeight || 480;
    const ctx2d = camCanvas.getContext("2d");
    ctx2d.drawImage(videoEl, 0, 0, camCanvas.width, camCanvas.height);

    camCanvas.toBlob(function (blob) {
      if (!blob) {
        camBusy = false;
        return;
      }
      const fd = new FormData();
      fd.append("frame", blob, "frame.png");
      fetch("/api/decode-frame", {
        method: "POST",
        headers: { "X-CSRF-Token": getCsrfToken() },
        body: fd,
      })
        .then(function (r) {
          return r.json();
        })
        .then(function (res) {
          if (res && res.decoded && res.data) {
            lastDecodedPayload = res.data;
            if (camDecodedText) camDecodedText.textContent = res.data;
            if (camDecodedBox) camDecodedBox.classList.remove("hidden");
            if (camStatus) camStatus.textContent = "QR code decoded! Review payload below (not opened).";
            stopCamera();
          }
        })
        .catch(function () {})
        .finally(function () {
          camBusy = false;
        });
    }, "image/png");
  }

  function startCamera() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      if (camStatus) camStatus.textContent = "Camera scanning is not supported in this browser. Please upload an image.";
      return;
    }
    if (camDecodedBox) camDecodedBox.classList.add("hidden");
    if (camStatus) camStatus.textContent = "Requesting camera permission...";

    navigator.mediaDevices
      .getUserMedia({ video: { facingMode: "environment" } })
      .then(function (stream) {
        mediaStream = stream;
        if (videoEl) {
          videoEl.srcObject = stream;
          videoEl.play();
        }
        if (startCamBtn) startCamBtn.classList.add("hidden");
        if (stopCamBtn) stopCamBtn.classList.remove("hidden");
        if (camStatus) camStatus.textContent = "Scanning frames locally with OpenCV...";
        camInterval = window.setInterval(captureAndDecodeFrame, 900);
      })
      .catch(function (err) {
        if (camStatus) camStatus.textContent = "Camera unavailable: " + (err && err.message ? err.message : "permission denied");
      });
  }

  if (startCamBtn) startCamBtn.addEventListener("click", startCamera);
  if (stopCamBtn) stopCamBtn.addEventListener("click", stopCamera);
  if (rescanCamBtn) rescanCamBtn.addEventListener("click", startCamera);

  if (investigateCamBtn) {
    investigateCamBtn.addEventListener("click", function () {
      if (!lastDecodedPayload) return;
      investigateCamBtn.disabled = true;
      investigateCamBtn.textContent = "Investigating...";
      fetch("/api/investigate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken(),
        },
        body: JSON.stringify({
          target_url: lastDecodedPayload,
          source_type: "qr_camera",
        }),
      })
        .then(function (r) {
          return r.json();
        })
        .then(function (res) {
          if (res && res.redirect_url) {
            window.location.href = res.redirect_url;
          } else {
            investigateCamBtn.disabled = false;
            investigateCamBtn.textContent = "Investigate Destination";
          }
        })
        .catch(function () {
          investigateCamBtn.disabled = false;
          investigateCamBtn.textContent = "Investigate Destination";
        });
    });
  }

  // 7. VirusTotal-Style Report Tabs
  const reportTabs = document.querySelectorAll("[data-report-tab]");
  const reportPanels = document.querySelectorAll(".report-panel");

  function activateReportTab(tabName) {
    reportTabs.forEach(function (tab) {
      const active = tab.getAttribute("data-report-tab") === tabName;
      tab.classList.toggle("active", active);
      tab.setAttribute("aria-selected", String(active));
    });
    reportPanels.forEach(function (panel) {
      panel.classList.toggle("hidden", panel.id !== "tab-" + tabName);
    });
  }

  reportTabs.forEach(function (tab, idx) {
    tab.addEventListener("click", function () {
      activateReportTab(tab.getAttribute("data-report-tab"));
    });
    tab.addEventListener("keydown", function (event) {
      if (event.key === "ArrowRight") {
        const next = reportTabs[(idx + 1) % reportTabs.length];
        next.focus();
        activateReportTab(next.getAttribute("data-report-tab"));
      } else if (event.key === "ArrowLeft") {
        const prev = reportTabs[(idx - 1 + reportTabs.length) % reportTabs.length];
        prev.focus();
        activateReportTab(prev.getAttribute("data-report-tab"));
      }
    });
  });

  // 8. Radial Score Rings & Trend Bar Heights
  const scoreRings = document.querySelectorAll(".score-ring-fill[data-score]");
  scoreRings.forEach(function (ring) {
    const rawScore = Number(ring.getAttribute("data-score") || "0");
    const clampedScore = Math.max(0, Math.min(100, rawScore));
    const circumference = 2 * Math.PI * 50;
    const targetOffset = circumference - (clampedScore / 100) * circumference;
    window.requestAnimationFrame(function () {
      ring.style.strokeDashoffset = String(targetOffset);
    });
  });

  const trendBars = document.querySelectorAll(".trend-bar-fill[data-height]");
  trendBars.forEach(function (bar) {
    const h = Math.max(6, Math.min(100, Number(bar.getAttribute("data-height") || "10")));
    bar.style.height = h + "%";
  });

  // 9. Safe Payload Copy Button
  const copyBtn = document.getElementById("copyPayloadBtn");
  if (copyBtn) {
    copyBtn.addEventListener("click", function () {
      const targetId = copyBtn.getAttribute("data-copy-target");
      const targetEl = targetId ? document.getElementById(targetId) : null;
      if (!targetEl) return;
      const text = targetEl.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () {
          copyBtn.textContent = "Copied!";
          window.setTimeout(function () {
            copyBtn.textContent = "Copy Payload";
          }, 1800);
        });
      }
    });
  }

  // 10. Confirm prompts & client-storage cleanup on logout/session reset
  const confirmForms = document.querySelectorAll("form[data-confirm]");
  confirmForms.forEach(function (form) {
    form.addEventListener("submit", function (event) {
      const msg = form.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        event.preventDefault();
      }
    });
  });

  const clearStorageForms = document.querySelectorAll("form[data-clear-storage]");
  clearStorageForms.forEach(function (form) {
    form.addEventListener("submit", function () {
      try {
        window.sessionStorage.clear();
        window.localStorage.clear();
      } catch (_err) {}
    });
  });
})();
