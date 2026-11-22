<!--
  Full-screen unlock prompt shown when the encrypted database could not be
  opened with the machine key (hardware change / reinstall / pending decrypt).
  The backend blocks every data API with 423 until this succeeds.
-->
<template>
  <div v-if="visible" class="enc-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="unlock-title">
    <div class="enc-modal">
      <h2 id="unlock-title" class="enc-title">{{ pendingDecrypt ? t('encryption.decryptTitle') : t('encryption.unlockTitle') }}</h2>
      <p class="help-text">{{ pendingDecrypt ? t('encryption.decryptHelp') : t('encryption.unlockHelp') }}</p>
      <form @submit.prevent="submit">
        <label class="enc-label" for="unlock-secret">
          {{ useRecovery ? t('encryption.recoveryCode') : t('encryption.password') }}
        </label>
        <input
          id="unlock-secret"
          v-model="secret"
          class="memphis-text-input"
          :type="useRecovery ? 'text' : 'password'"
          :autocomplete="useRecovery ? 'off' : 'current-password'"
          autofocus
        />
        <label class="enc-check">
          <input v-model="useRecovery" type="checkbox" @change="secret = ''" />
          {{ t('encryption.useRecovery') }}
        </label>
        <p v-if="error" class="enc-error">{{ error }}</p>
        <button class="enc-submit" type="submit" :disabled="busy || !secret">
          {{ busy ? t('common.saving') : t('encryption.unlock') }}
        </button>
      </form>
    </div>
  </div>
</template>

<script setup>
import { inject, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from '../i18n/index.js'

const { t } = useI18n()
const apiBase = inject('apiBase') ?? ''
const visible = ref(false)
const busy = ref(false)
const secret = ref('')
const useRecovery = ref(false)
const error = ref('')
const pendingDecrypt = ref(false)
let timer = null

async function check() {
  try {
    const response = await fetch(`${apiBase}/api/encryption/status`, { cache: 'no-store' })
    if (!response.ok) return
    const status = await response.json()
    visible.value = Boolean(status.locked)
    pendingDecrypt.value = visible.value && status.enabled === false
    // Once unlocked, stop polling: a normal SPA session must not keep the
    // on-demand Kestrel host alive with a request every 3 seconds.
    if (!visible.value && timer) {
      clearInterval(timer)
      timer = null
    }
  } catch {
    // Backend not up yet; the next poll retries.
  }
}

async function submit() {
  if (busy.value || !secret.value) return
  busy.value = true
  error.value = ''
  try {
    const body = useRecovery.value
      ? { recoveryCode: secret.value }
      : { password: secret.value }
    const response = await fetch(`${apiBase}/api/encryption/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    })
    if (!response.ok) {
      error.value = response.status === 401
        ? t('encryption.incorrectSecret')
        : t('encryption.unlockFailed')
      return
    }
    visible.value = false
    // Re-fetch every view against the now-unlocked database.
    window.location.reload()
  } catch {
    error.value = t('encryption.unlockFailed')
  } finally {
    busy.value = false
  }
}

onMounted(() => {
  check()
  timer = setInterval(check, 3000)
})
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
})
</script>
