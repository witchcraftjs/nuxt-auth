<template>
<WSimpleInput
	v-model="username"
	class="bg-bg dark:bg-neutral-800"
	aria-label="Username"
	placeholder="Username"
/>
<WCheckbox
	v-model="bypassRegistration"
	class="bg-bg dark:bg-neutral-800 dark:checked:after:border-neutral-800"
	label="Bypass Registration for New Users"
/>
</template>

<script setup lang="ts">
const username = defineModel<string>("username", { required: true })
const bypassRegistration = defineModel<boolean>("bypassRegistration", { required: true })
</script>
