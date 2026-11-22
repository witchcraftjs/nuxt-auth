import { createConfig } from "@alanscodelog/eslint-config"

export default await createConfig({}, pipeline => {
	pipeline.append({
		files: ["playground/app-electron/**/*.ts"],
		rules: {
			// the nearest package.json is electron-builder's second one, which only lists what gets packaged
			"import-x/no-extraneous-dependencies": ["warn", {
				devDependencies: ["!src/**/*"],
				optionalDependencies: true,
				peerDependencies: true,
				packageDir: "./playground"
			}]
		}
	})
})
