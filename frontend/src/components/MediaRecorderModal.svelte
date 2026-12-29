<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { CircleStop, Mic, Pause, Play, RotateCcw, Save, Video, X } from '@lucide/svelte';
  import AlertBanner from './AlertBanner.svelte';
  import { closeDialog, modalDialog } from '../lib/dialog';
  import { t, type Locale } from '../lib/i18n';

  let {
    locale,
    dialogEl = $bindable(),
    onSave,
  }: {
    locale: Locale;
    dialogEl?: HTMLDialogElement;
    onSave: (blob: Blob, fileName: string, mimeType: string) => Promise<void> | void;
  } = $props();

  let captureMode = $state<'audio' | 'video'>('audio');
  let phase = $state<'idle' | 'recording' | 'paused' | 'preview'>('idle');
  let title = $state('');
  let error = $state('');
  let elapsedSecs = $state(0);
  let busy = $state(false);

  let cameras = $state<MediaDeviceInfo[]>([]);
  let mics = $state<MediaDeviceInfo[]>([]);
  let selectedCamera = $state('');
  let selectedMic = $state('');

  let stream: MediaStream | null = null;
  let recorder: MediaRecorder | null = null;
  let chunks: BlobPart[] = [];
  let timerId: number | null = null;
  let liveVideoEl: HTMLVideoElement | undefined = $state();
  let recordedBlob = $state<Blob | null>(null);
  let recordedMime = $state('audio/webm');
  let previewUrl = $state('');

  function stopTracks() {
    if (stream) {
      for (const track of stream.getTracks()) {
        track.stop();
      }
      stream = null;
    }
    if (liveVideoEl) {
      liveVideoEl.srcObject = null;
    }
  }

  function clearTimer() {
    if (timerId !== null) {
      window.clearInterval(timerId);
      timerId = null;
    }
  }

  function clearPreview() {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl);
      previewUrl = '';
    }
    recordedBlob = null;
  }

  function resetAll() {
    clearTimer();
    if (recorder && recorder.state !== 'inactive') {
      try {
        recorder.stop();
      } catch {
        // ignore
      }
    }
    recorder = null;
    chunks = [];
    stopTracks();
    clearPreview();
    elapsedSecs = 0;
    phase = 'idle';
    error = '';
  }

  export async function open() {
    resetAll();
    title = t(locale, 'recorderDefaultTitle');
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      error = t(locale, 'recorderUnsupportedErr');
    } else {
      await refreshDevices();
    }
    dialogEl?.showModal();
  }

  async function refreshDevices() {
    try {
      const devices = await navigator.mediaDevices.enumerateDevices();
      cameras = devices.filter((d) => d.kind === 'videoinput');
      mics = devices.filter((d) => d.kind === 'audioinput');
      if (!selectedCamera && cameras[0]) selectedCamera = cameras[0].deviceId;
      if (!selectedMic && mics[0]) selectedMic = mics[0].deviceId;
    } catch {
      // enumerateDevices may fail before permissions
    }
  }

  function pickMimeType(mode: 'audio' | 'video'): string {
    const candidates =
      mode === 'video'
        ? ['video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm', 'video/mp4']
        : ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg;codecs=opus'];
    for (const c of candidates) {
      if (typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported(c)) {
        return c;
      }
    }
    return mode === 'video' ? 'video/webm' : 'audio/webm';
  }

  async function startRecording() {
    error = '';
    clearPreview();
    chunks = [];
    elapsedSecs = 0;
    if (!navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      error = t(locale, 'recorderUnsupportedErr');
      return;
    }
    try {
      const constraints: MediaStreamConstraints = {
        audio: selectedMic ? { deviceId: { exact: selectedMic } } : true,
        video:
          captureMode === 'video'
            ? selectedCamera
              ? { deviceId: { exact: selectedCamera }, width: { ideal: 1280 }, height: { ideal: 720 } }
              : { width: { ideal: 1280 }, height: { ideal: 720 } }
            : false,
      };
      stream = await navigator.mediaDevices.getUserMedia(constraints);
      await refreshDevices();

      const mimeType = pickMimeType(captureMode);
      recordedMime = mimeType;
      const mr = new MediaRecorder(stream, { mimeType });
      recorder = mr;

      mr.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) chunks.push(ev.data);
      };
      mr.onstop = () => {
        clearTimer();
        stopTracks();
        const blob = new Blob(chunks, { type: recordedMime });
        recordedBlob = blob;
        previewUrl = URL.createObjectURL(blob);
        phase = 'preview';
      };

      mr.start(250);
      phase = 'recording';
      await tick();
      if (captureMode === 'video' && liveVideoEl) {
        liveVideoEl.srcObject = stream;
        await liveVideoEl.play().catch(() => {});
      }
      timerId = window.setInterval(() => {
        if (phase === 'recording') {
          elapsedSecs += 1;
        }
      }, 1000);
    } catch {
      stopTracks();
      error = t(locale, 'recorderPermissionErr');
      phase = 'idle';
    }
  }

  function pauseOrResume() {
    if (!recorder) return;
    if (recorder.state === 'recording') {
      recorder.pause();
      phase = 'paused';
    } else if (recorder.state === 'paused') {
      recorder.resume();
      phase = 'recording';
    }
  }

  function stopRecording() {
    if (recorder && recorder.state !== 'inactive') {
      recorder.stop();
    }
  }

  async function handleClose() {
    resetAll();
    await closeDialog(dialogEl);
  }

  async function saveRecording() {
    if (!recordedBlob) return;
    busy = true;
    try {
      const baseMime = recordedMime.split(';')[0].trim();
      const ext = baseMime.includes('mp4') ? 'mp4' : baseMime.includes('ogg') ? 'ogg' : 'webm';
      const safeTitle = (title.trim() || t(locale, 'recorderDefaultTitle'))
        .replace(/[/\\?%*:|"<>]/g, '-')
        .slice(0, 64);
      const fileName = `${safeTitle}.${ext}`;
      const blob = recordedBlob;
      await handleClose();
      await onSave(blob, fileName, baseMime);
    } finally {
      busy = false;
    }
  }

  function formatDuration(secs: number): string {
    const m = Math.floor(secs / 60);
    const s = secs % 60;
    return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }

  onDestroy(() => {
    resetAll();
  });
</script>

<dialog
  bind:this={dialogEl}
  {@attach modalDialog({ lightDismiss: false })}
  class={captureMode === 'video' ? 'dialog-editor' : 'dialog-wide'}
  aria-labelledby="rec-dlg-title"
>
  <div class="dialog-header">
    <div class="flex items-center gap-2.5">
      <h1 id="rec-dlg-title" class="text-lg sm:text-xl font-bold">{t(locale, 'recorderTitle')}</h1>
      {#if phase === 'recording'}
        <span class="pill pill-danger py-0.5 text-xs">
          <span class="rec-dot" aria-hidden="true"></span>
          <span class="tabular-nums">{formatDuration(elapsedSecs)}</span>
        </span>
      {:else if phase === 'paused'}
        <span class="pill pill-warn py-0.5 text-xs tabular-nums">
          {t(locale, 'recorderPausedLabel')} · {formatDuration(elapsedSecs)}
        </span>
      {/if}
    </div>
    <button type="button" class="btn btn-ghost btn-icon" aria-label={t(locale, 'close')} onclick={handleClose}>
      <X size={18} strokeWidth={2} aria-hidden="true" />
    </button>
  </div>

  <div class="dialog-body space-y-4">
    {#if error}
      <AlertBanner kind="error" message={error} {locale} onDismiss={() => (error = '')} />
    {/if}

    <div>
      <label for="rec-title-in" class="field-label">{t(locale, 'recorderTitleLabel')}</label>
      <input id="rec-title-in" type="text" bind:value={title} placeholder={t(locale, 'recorderDefaultTitle')} />
    </div>

    {#if phase === 'idle'}
      <div class="seg-toggle w-full" role="group" aria-label={t(locale, 'recorderTitle')}>
        <button
          type="button"
          class="seg-btn flex-1 inline-flex items-center justify-center gap-1.5"
          aria-pressed={captureMode === 'audio'}
          onclick={() => (captureMode = 'audio')}
        >
          <Mic size={15} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'recorderAudioOnly')}</span>
        </button>
        <button
          type="button"
          class="seg-btn flex-1 inline-flex items-center justify-center gap-1.5"
          aria-pressed={captureMode === 'video'}
          onclick={() => (captureMode = 'video')}
        >
          <Video size={15} strokeWidth={2} aria-hidden="true" />
          <span>{t(locale, 'recorderVideoAudio')}</span>
        </button>
      </div>

      {#if mics.length > 1 || (captureMode === 'video' && cameras.length > 1)}
        <div class="grid gap-3 sm:grid-cols-2">
          {#if mics.length > 1}
            <div>
              <label for="rec-mic" class="field-label">{t(locale, 'recorderDeviceMic')}</label>
              <select id="rec-mic" bind:value={selectedMic}>
                {#each mics as m, idx}
                  <option value={m.deviceId}>{m.label || `${t(locale, 'recorderDeviceMic')} ${idx + 1}`}</option>
                {/each}
              </select>
            </div>
          {/if}
          {#if captureMode === 'video' && cameras.length > 1}
            <div>
              <label for="rec-cam" class="field-label">{t(locale, 'recorderDeviceCamera')}</label>
              <select id="rec-cam" bind:value={selectedCamera}>
                {#each cameras as c, idx}
                  <option value={c.deviceId}>{c.label || `${t(locale, 'recorderDeviceCamera')} ${idx + 1}`}</option>
                {/each}
              </select>
            </div>
          {/if}
        </div>
      {/if}
    {/if}

    {#if (phase === 'recording' || phase === 'paused') && captureMode === 'video'}
      <div class="rounded-2xl overflow-hidden border bg-black" style="border-color: var(--border)">
        <video
          bind:this={liveVideoEl}
          autoplay
          muted
          playsinline
          class="w-full aspect-video max-h-[62vh] object-contain"
          style="transform: scaleX(-1);"
        ></video>
      </div>
    {:else if phase === 'recording' || phase === 'paused'}
      <div class="card-muted flex items-center justify-center gap-3 py-10">
        <Mic size={30} strokeWidth={1.8} style="color: var(--accent)" aria-hidden="true" />
        <div class="space-y-0.5">
          <p class="font-semibold text-sm">
            {phase === 'recording' ? t(locale, 'recorderRecordingLabel') : t(locale, 'recorderPausedLabel')}
          </p>
          <p class="text-2xl font-bold font-mono tabular-nums">{formatDuration(elapsedSecs)}</p>
        </div>
      </div>
    {/if}

    {#if phase === 'preview' && previewUrl}
      <div class="card-muted space-y-2">
        <span class="field-label mb-0">{t(locale, 'recorderFileLabel')}</span>
        {#if captureMode === 'video'}
          <!-- svelte-ignore a11y_media_has_caption -->
          <video src={previewUrl} controls playsinline class="w-full aspect-video max-h-[62vh] bg-black rounded-xl"></video>
        {:else}
          <audio src={previewUrl} controls class="w-full"></audio>
        {/if}
      </div>
    {/if}
  </div>

  <div class="dialog-footer">
    {#if phase === 'idle'}
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={handleClose}>{t(locale, 'cancel')}</button>
      <button type="button" class="btn btn-primary w-full sm:w-auto" onclick={startRecording}>
        {#if captureMode === 'video'}
          <Video size={17} strokeWidth={1.9} aria-hidden="true" />
        {:else}
          <Mic size={17} strokeWidth={1.9} aria-hidden="true" />
        {/if}
        <span>{t(locale, 'recorderStart')}</span>
      </button>
    {:else if phase === 'recording' || phase === 'paused'}
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={pauseOrResume}>
        {#if phase === 'recording'}
          <Pause size={16} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'recorderPause')}</span>
        {:else}
          <Play size={16} strokeWidth={1.9} aria-hidden="true" />
          <span>{t(locale, 'recorderResume')}</span>
        {/if}
      </button>
      <button type="button" class="btn btn-danger w-full sm:w-auto" onclick={stopRecording}>
        <CircleStop size={17} strokeWidth={1.9} aria-hidden="true" />
        <span>{t(locale, 'recorderStop')}</span>
      </button>
    {:else}
      <button type="button" class="btn btn-secondary w-full sm:w-auto" onclick={resetAll}>
        <RotateCcw size={16} strokeWidth={1.9} aria-hidden="true" />
        <span>{t(locale, 'recorderRetake')}</span>
      </button>
      <button type="button" class="btn btn-primary w-full sm:w-auto" disabled={busy} onclick={saveRecording}>
        <Save size={16} strokeWidth={1.9} aria-hidden="true" />
        <span>{t(locale, 'recorderSaveBtn')}</span>
      </button>
    {/if}
  </div>
</dialog>
