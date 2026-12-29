// Shared schema-backed types for the Models feature modules (zero casts).

import type { components } from "../../shared/api/schema";

export type LlmConfig = components["schemas"]["LlmConfigOut"];
export type LlmProvider = components["schemas"]["LlmProviderOut"];
export type LlmKey = components["schemas"]["LlmKeyOut"];
export type LlmModel = components["schemas"]["LlmModelOut"];
export type CatalogStatus = components["schemas"]["CatalogStatusOut"];
export type CatalogModel = components["schemas"]["CatalogModelOut"];
export type ModelTestResult = components["schemas"]["ModelTestResultOut"];
export type LlmUsageItem = components["schemas"]["LlmUsageItemOut"];
export type LabBudget = components["schemas"]["LabBudgetOut"];
export type LabSummary = components["schemas"]["Lab"];
