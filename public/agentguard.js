const byId = id => document.getElementById(id);
const state = { user: null, csrf: "", organizationId: null, role: null, mode: "login", historyPage: 1, chatMessages: [], conversationId: null, resetToken: null, invitationToken: null };
const historyLimit = 20;

function node(tag, className = "", text = "") {
	const element = document.createElement(tag);
	if (className) element.className = className;
	if (text) element.textContent = text;
	return element;
}

function setNotice(id, text, kind = "") {
	const element = byId(id);
	if (!element) return;
	element.textContent = text;
	element.className = `notice${kind ? ` ${kind}` : ""}`;
}

function downloadJson(filename, data) {
	const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
	const objectUrl = URL.createObjectURL(blob);
	const link = document.createElement("a");
	link.href = objectUrl;
	link.download = filename;
	document.body.append(link);
	link.click();
	link.remove();
	setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}

async function api(path, method = "GET", data, allowUnauthorized = false) {
	const headers = new Headers();
	if (data !== undefined) headers.set("Content-Type", "application/json");
	if (!["GET", "HEAD"].includes(method) && state.csrf) headers.set("X-CSRF-Token", state.csrf);
	const response = await fetch(path, {
		method,
		headers,
		credentials: "same-origin",
		body: data === undefined ? undefined : JSON.stringify(data)
	});
	const contentType = response.headers.get("content-type") || "";
	const result = contentType.includes("application/json") ? await response.json() : null;
	if (response.status === 401 && !allowUnauthorized) {
		showAuth();
		throw new Error(result?.error || "Please sign in again.");
	}
	if (!response.ok) throw new Error(result?.error || "The request could not be completed.");
	return result;
}

function showAuth() {
	state.user = null;
	state.csrf = "";
	state.organizationId = null;
	state.role = null;
	state.conversationId = null;
	state.chatMessages = [];
	const log = byId("chat-messages");
	if (log) log.replaceChildren();
	byId("app-view").hidden = true;
	byId("auth-view").hidden = false;
	byId("header-actions").hidden = true;
}

function showApp() {
	byId("auth-view").hidden = true;
	byId("app-view").hidden = false;
	byId("header-actions").hidden = false;
	byId("current-user").textContent = state.user.name || state.user.email;
}

function setAuthMode(mode) {
	state.mode = mode;
	const registration = mode === "register";
	byId("auth-title").textContent = registration ? "Create your AgentGuard account" : "Sign in to AgentGuard";
	byId("auth-submit").textContent = registration ? "Create account" : "Sign in";
	byId("auth-mode").textContent = registration ? "Back to sign in" : "Create an account";
	byId("name-field").hidden = !registration;
	byId("organization-field").hidden = !registration;
	byId("name-field").querySelector("input").required = registration;
	byId("organization-field").querySelector("input").required = registration;
	byId("auth-form").elements.password.autocomplete = registration ? "new-password" : "current-password";
	setNotice("auth-message", "");
}

function showCard(cardId) {
	for (const id of ["auth-card", "forgot-card", "reset-card", "mfa-login-card"]) byId(id).hidden = id !== cardId;
}

async function loadOrganizations() {
	const data = await api("/api/orgs");
	const selector = byId("organization-select");
	selector.replaceChildren();
	for (const org of data.organizations) {
		const option = node("option", "", org.name);
		option.value = org.id;
		selector.append(option);
	}
	if (!data.organizations.length) {
		state.organizationId = null;
		state.role = null;
		byId("transfer-form").hidden = true;
		byId("organization-delete-form").hidden = true;
		setNotice("workspace-message", "Create an organization to get started.");
		return;
	}
	if (!data.organizations.some(org => org.id === state.organizationId)) state.organizationId = data.organizations[0].id;
	selector.value = state.organizationId;
	state.role = data.organizations.find(org => org.id === state.organizationId)?.role || null;
	await loadOrganizationData();
}

async function loadOrganizationData() {
	if (!state.organizationId) return;
	byId("organization-select").value = state.organizationId;
	const canManage = state.role === "owner" || state.role === "admin";
	const isOwner = state.role === "owner";
	byId("invite-form").hidden = !canManage;
	byId("invite-form").elements.role.querySelector('option[value="admin"]').disabled = state.role === "admin";
	byId("members-section").hidden = !canManage;
	byId("organization-settings-form").hidden = !canManage;
	byId("audit-refresh").hidden = !canManage;
	byId("audit-export-button").hidden = !canManage;
	byId("audit-section").hidden = !canManage;
	byId("chat-audit-section").hidden = !canManage;
	for (const id of ["enterprise-section", "api-keys-section", "sso-section", "saml-section", "contract-section", "scim-section", "siem-section"]) byId(id).hidden = !canManage;
	byId("assessment-section").hidden = state.role === "viewer";
	byId("chat-section").hidden = state.role === "viewer";
	byId("transfer-form").hidden = !isOwner;
	byId("organization-delete-form").hidden = !isOwner;
	byId("audit-list").replaceChildren();
	const loads = [loadHistory(), loadOrganizationSettings(), loadMonitoring(), loadAiSecurity()];
	if (canManage) loads.push(loadMembers(), loadInvitations(), loadAudit(), loadAuditArchives(), loadEnterpriseStatus(), loadContract(), loadApiKeys(), loadSso(), loadSaml(), loadScimTokens(), loadScimGroups(), loadSiem(), loadOutbox());
	if (state.role !== "viewer") loads.push(loadChatHistory());
	await Promise.allSettled(loads);
}

async function loadOrganizationSettings() {
	if (!["owner", "admin"].includes(state.role)) return;
	try {
		const organization = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}`);
		byId("organization-settings-form").elements.name.value = organization.name;
		byId("organization-settings-form").elements.assessmentRetentionDays.value = organization.assessment_retention_days;
		byId("organization-settings-form").elements.chatRetentionDays.value = organization.chat_retention_days ?? "";
		byId("organization-settings-form").elements.requireMfa.checked = Boolean(organization.require_mfa);
		byId("chat-audit-enabled").checked = Boolean(organization.chat_audit_enabled);
	} catch (error) {
		setNotice("workspace-message", error.message, "error");
	}
}

async function loadHistory() {
	const filter = byId("severity-filter").value;
	const query = new URLSearchParams({ page: String(state.historyPage), limit: String(historyLimit) });
	if (filter) query.set("severity", filter);
	const target = byId("history-list");
	target.replaceChildren(node("p", "muted", "Loading assessment history…"));
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments?${query}`);
		target.replaceChildren();
		if (!result.assessments.length) target.append(node("p", "muted", "No assessments yet."));
		for (const assessment of result.assessments) {
			const card = node("article", "item");
			const title = node("h3", "", `${assessment.outcome.replaceAll("_", " ")} · ${assessment.severity}`);
			const date = node("p", "muted", new Date(assessment.created_at * 1000).toLocaleString());
			const actions = node("div", "row");
			const open = node("button", "secondary", "View findings");
			open.type = "button";
			open.addEventListener("click", () => showAssessment(assessment.id));
			actions.append(open);
			if (["owner", "admin"].includes(state.role)) {
				const remove = node("button", "danger", "Delete");
				remove.type = "button";
				remove.addEventListener("click", async () => {
					if (!window.confirm("Delete this assessment permanently?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments/${encodeURIComponent(assessment.id)}`, "DELETE", { confirm: true });
						setNotice("assessment-message", "Assessment deleted.", "success");
						await loadHistory();
					} catch (error) {
						setNotice("assessment-message", error.message, "error");
					}
				});
				actions.append(remove);
			}
			card.append(title, date, actions);
			target.append(card);
		}
		byId("history-page").textContent = `Page ${result.page} · ${result.total} total`;
		byId("history-previous").disabled = result.page <= 1;
		byId("history-next").disabled = result.page * result.limit >= result.total;
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadMembers() {
	const target = byId("member-list");
	target.replaceChildren();
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/members`);
		const transferSelect = byId("transfer-owner");
		const previousSelection = transferSelect.value;
		transferSelect.replaceChildren();
		const eligible = result.members.filter(member => member.role !== "owner");
		for (const member of eligible) {
			const option = node("option", "", `${member.email} (${member.role})`);
			option.value = member.user_id;
			transferSelect.append(option);
		}
		if (!eligible.length) {
			const option = node("option", "", "No eligible members");
			option.value = "";
			option.disabled = true;
			option.selected = true;
			transferSelect.append(option);
		} else if (eligible.some(member => member.user_id === previousSelection)) {
			transferSelect.value = previousSelection;
		}
		for (const member of result.members) {
			const card = node("article", "item");
			const identity = node("h3", "", member.email);
			const details = node("p", "muted", `${member.role} · joined ${new Date(member.joined_at * 1000).toLocaleDateString()}`);
			card.append(identity, details);
			if (["owner", "admin"].includes(state.role) && member.role !== "owner" && !(state.role === "admin" && member.role === "admin")) {
				const actions = node("div", "row");
				const roles = document.createElement("select");
				roles.setAttribute("aria-label", `Role for ${member.email}`);
				for (const role of ["admin", "analyst", "viewer"]) {
					if (state.role === "admin" && role === "admin" && member.role !== "admin") continue;
					const option = node("option", "", role);
					option.value = role;
					option.selected = role === member.role;
					roles.append(option);
				}
				roles.addEventListener("change", async () => {
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/members/${encodeURIComponent(member.user_id)}`, "PATCH", { role: roles.value });
						setNotice("member-message", "Member role updated.", "success");
						await loadMembers();
					} catch (error) {
						setNotice("member-message", error.message, "error");
					}
				});
				const remove = node("button", "danger", "Remove");
				remove.type = "button";
				remove.addEventListener("click", async () => {
					if (!window.confirm(`Remove ${member.email} from this organization?`)) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/members/${encodeURIComponent(member.user_id)}`, "DELETE", { confirm: true });
						setNotice("member-message", "Member removed.", "success");
						await loadMembers();
					} catch (error) {
						setNotice("member-message", error.message, "error");
					}
				});
				actions.append(roles, remove);
				card.append(actions);
			}
			target.append(card);
		}
		if (!result.members.length) target.append(node("p", "muted", "No organization members."));
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadInvitations() {
	if (!["owner", "admin"].includes(state.role)) return;
	const target = byId("invitation-list");
	target.replaceChildren(node("p", "muted", "Loading pending invitations…"));
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/invitations`);
		target.replaceChildren();
		if (!result.invitations.length) target.append(node("p", "muted", "No pending invitations."));
		for (const invitation of result.invitations) {
			const card = node("article", "item");
			card.append(
				node("h3", "", invitation.email),
				node("p", "muted", `${invitation.role} · expires ${new Date(invitation.expires_at * 1000).toLocaleString()}`)
			);
			const revoke = node("button", "danger", "Revoke");
			revoke.type = "button";
			revoke.addEventListener("click", async () => {
				if (!window.confirm(`Revoke the invitation for ${invitation.email}?`)) return;
				try {
					await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/invitations/${encodeURIComponent(invitation.id)}`, "DELETE", { confirm: true });
					setNotice("member-message", "Invitation revoked.", "success");
					await loadInvitations();
				} catch (error) {
					setNotice("member-message", error.message, "error");
				}
			});
			card.append(revoke);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadAuditArchives() {
	if (!["owner", "admin"].includes(state.role)) return;
	const target = byId("audit-archive-list");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/audit-logs/archives`);
		target.replaceChildren();
		if (!result.archives.length) target.append(node("p", "muted", "No sealed audit archives yet."));
		for (const archive of result.archives) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${archive.event_count} events archived`),
				node("p", "muted", `Window ${new Date(archive.period_start * 1000).toLocaleString()} to ${new Date(archive.period_end * 1000).toLocaleString()}`),
				node("p", "muted", `Digest ${archive.digest_sha256}`)
			);
			const open = node("button", "secondary", "Download archive");
			open.type = "button";
			open.addEventListener("click", () => downloadAuditArchive(archive.id));
			card.append(open);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function downloadAuditArchive(id) {
	try {
		const archive = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/audit-logs/archives/${encodeURIComponent(id)}`);
		downloadJson(`AgentGuard-audit-archive-${id}.json`, archive);
		setNotice("audit-message", "Sealed audit archive downloaded and verified.", "success");
	} catch (error) {
		setNotice("audit-message", error.message, "error");
	}
}

async function loadAudit() {
	const target = byId("audit-list");
	if (!["owner", "admin"].includes(state.role)) {
		target.replaceChildren(node("p", "muted", "Audit log access is limited to owners and admins."));
		return;
	}
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/audit-logs`);
		target.replaceChildren();
		if (!result.entries.length) target.append(node("p", "muted", "No audit entries."));
		for (const entry of result.entries) {
			const card = node("article", "item");
			card.append(node("h3", "", entry.event_type), node("p", "muted", new Date(entry.created_at * 1000).toLocaleString()));
			let metadata = entry.metadata_json;
			try { metadata = JSON.stringify(JSON.parse(entry.metadata_json), null, 2); } catch { /* keep raw metadata */ }
			card.append(node("pre", "muted", metadata));
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadChatAudit() {
	const target = byId("chat-audit-list");
	const reason = byId("chat-audit-reason").value.trim();
	if (!reason) { setNotice("chat-audit-message", "An access reason is required.", "error"); return; }
	if (!["owner", "admin"].includes(state.role)) { target.replaceChildren(node("p", "muted", "Chat audit access is limited to owners and admins.")); return; }
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/audit?reason=${encodeURIComponent(reason)}&page=1&limit=20`);
		target.replaceChildren();
		if (!result.conversations.length) target.append(node("p", "muted", "No chat conversations."));
		for (const conversation of result.conversations) {
			const card = node("article", "item");
			card.append(node("h3", "", conversation.title || conversation.conversationId));
			for (const message of conversation.messages || []) {
				card.append(node("p", "", `${message.role}: ${message.content}`));
			}
			target.append(card);
		}
		setNotice("chat-audit-message", `Loaded ${result.conversations.length} conversations.`, "success");
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
		setNotice("chat-audit-message", error.message, "error");
	}
}

async function updateChatAuditConfig() {
	const enabled = byId("chat-audit-enabled").checked;
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/audit-config`, "PATCH", { enabled });
		byId("chat-audit-enabled").checked = Boolean(result.enabled);
		setNotice("chat-audit-message", `Chat auditing ${result.enabled ? "enabled" : "disabled"}.`, "success");
	} catch (error) { setNotice("chat-audit-message", error.message, "error"); }
}

async function downloadChatAuditExport() {
	const reason = byId("chat-audit-reason").value.trim();
	if (!reason) { setNotice("chat-audit-message", "An access reason is required.", "error"); return; }
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/audit`, "POST", { reason });
		downloadJson(`chat-audit-${state.organizationId}.json`, result);
		setNotice("chat-audit-message", `Exported ${result.count} messages.`, "success");
	} catch (error) { setNotice("chat-audit-message", error.message, "error"); }
}

function displayResult(result, target) {
	target.replaceChildren();
	const summary = node("p", "", `${result.outcome.replaceAll("_", " ")} · ${result.summary.risks} risks · ${result.summary.passed} passed`);
	target.append(summary);
	for (const check of result.checks) {
		const card = node("article", "item");
		card.append(node("h3", "", `${check.title} · ${check.status} · ${check.severity}`));
		card.append(node("p", "", check.evidence));
		card.append(node("p", "muted", `Recommendation: ${check.recommendation}`));
		target.append(card);
	}
	for (const limitation of result.limitations || []) target.append(node("p", "muted", `Limitation: ${limitation}`));
}

async function showAssessment(id) {
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments/${encodeURIComponent(id)}`);
		displayResult(result.result, byId("assessment-result"));
		byId("assessment-result").prepend(node("p", "muted", `Assessment ${result.id} · ${new Date(result.createdAt * 1000).toLocaleString()}`));
		byId("report-button").dataset.assessmentId = result.id;
		byId("report-button").hidden = false;
	} catch (error) {
		setNotice("assessment-message", error.message, "error");
	}
}

async function runAssessment() {
	const button = byId("assessment-button");
	button.disabled = true;
	setNotice("assessment-message", "Analyzing sanitized configuration…");
	byId("report-button").hidden = true;
	try {
		const config = JSON.parse(byId("config-input").value);
		if (!config || typeof config !== "object" || Array.isArray(config)) throw new Error("Configuration must be a JSON object.");
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments`, "POST", { config });
		displayResult(result.result, byId("assessment-result"));
		byId("report-button").dataset.assessmentId = result.id;
		byId("report-button").hidden = false;
		setNotice("assessment-message", "Assessment complete. Original configuration was not saved.", "success");
		state.historyPage = 1;
		await loadHistory();
	} catch (error) {
		setNotice("assessment-message", error.message || "Invalid JSON input.", "error");
	} finally {
		button.disabled = false;
	}
}

async function downloadReport() {
	const id = byId("report-button").dataset.assessmentId;
	if (!id) return;
	try {
		const report = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments/${encodeURIComponent(id)}?format=json`);
		downloadJson(`AgentGuard-report-${id}.json`, report);
		setNotice("assessment-message", "Assessment report exported.", "success");
	} catch (error) {
		setNotice("assessment-message", error.message, "error");
	}
}

async function downloadAssessmentExport() {
	try {
		const report = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/assessments/export`);
		downloadJson(`AgentGuard-assessments-${state.organizationId}.json`, report);
		setNotice("assessment-message", `Exported ${report.count} assessments.`, "success");
	} catch (error) {
		setNotice("assessment-message", error.message, "error");
	}
}

async function downloadAuditExport() {
	try {
		const report = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/audit-logs/export`);
		downloadJson(`AgentGuard-audit-${state.organizationId}.json`, report);
		setNotice("workspace-message", `Exported ${report.count} audit entries.`, "success");
	} catch (error) {
		setNotice("workspace-message", error.message, "error");
	}
}

async function exportAccount() {
	try {
		const data = await api("/api/account/export");
		downloadJson("AgentGuard-account-export.json", data);
		setNotice("account-message", "Account data exported.", "success");
	} catch (error) {
		setNotice("account-message", error.message, "error");
	}
}

async function invite(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/invitations`, "POST", { email: values.get("email"), role: values.get("role") });
		form.reset();
		setNotice("member-message", result.message || "If the address can be invited, an invitation will be sent.", "success");
		await loadMembers();
		await loadInvitations();
	} catch (error) {
		setNotice("member-message", error.message, "error");
	}
}

function appendChatMessage(role, text) {
	const log = byId("chat-messages");
	log.append(node("div", `message ${role}`, text));
	log.scrollTop = log.scrollHeight;
}

function readStreamContent(value) {
	if (typeof value?.response === "string") return value.response;
	const content = value?.choices?.[0]?.delta?.content;
	return typeof content === "string" ? content : "";
}

function resetChat() {
	state.conversationId = null;
	state.chatMessages = [];
	const log = byId("chat-messages");
	if (!log) return;
	log.replaceChildren();
	log.append(node("div", "message assistant", "Hello. Ask me about defensive AI-agent security practices."));
}

async function openConversation(id) {
	try {
		const data = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/conversations/${encodeURIComponent(id)}`);
		state.conversationId = data.conversation.id;
		state.chatMessages = data.messages.map(message => ({ role: message.role, content: message.content }));
		const log = byId("chat-messages");
		log.replaceChildren();
		for (const message of state.chatMessages) appendChatMessage(message.role, message.content);
		setNotice("chat-status", `Loaded saved conversation. History expires after ${data.retentionDays} days.`);
	} catch (error) {
		setNotice("chat-status", error.message, "error");
	}
}

async function loadChatHistory() {
	if (state.role === "viewer") return;
	const target = byId("chat-history");
	target.replaceChildren(node("p", "muted", "Loading saved conversations…"));
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/conversations`);
		target.replaceChildren();
		if (!result.conversations.length) {
			target.append(node("p", "muted", `No saved conversations. History is deleted after ${result.retentionDays} days.`));
			return;
		}
		for (const conversation of result.conversations) {
			const card = node("article", "item");
			const open = node("button", "secondary", conversation.title);
			open.type = "button";
			open.addEventListener("click", () => openConversation(conversation.id));
			const metadata = node("p", "muted", `${new Date(conversation.updated_at * 1000).toLocaleString()} · ${conversation.message_count} messages`);
			const remove = node("button", "danger", "Delete");
			remove.type = "button";
			remove.addEventListener("click", async () => {
				if (!window.confirm("Delete this saved conversation?")) return;
				try {
					await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat/conversations/${encodeURIComponent(conversation.id)}`, "DELETE", { confirm: true });
					if (state.conversationId === conversation.id) resetChat();
					setNotice("chat-status", "Saved conversation deleted.", "success");
					await loadChatHistory();
				} catch (error) {
					setNotice("chat-status", error.message, "error");
				}
			});
			card.append(open, metadata, remove);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function sendChat(event) {
	event.preventDefault();
	const input = byId("user-input");
	const text = input.value.trim();
	if (!text || text.length > 6000) return;
	const button = byId("send-button");
	button.disabled = true;
	input.disabled = true;
	appendChatMessage("user", text);
	state.chatMessages.push({ role: "user", content: text });
	input.value = "";
	setNotice("chat-status", "AgentGuard is responding…");
	let assistantText = "";
	const assistantNode = node("div", "message assistant");
	byId("chat-messages").append(assistantNode);
	try {
		const payload = { messages: state.chatMessages.slice(-30) };
		if (state.conversationId) payload.conversationId = state.conversationId;
		const response = await fetch(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
			credentials: "same-origin",
			body: JSON.stringify(payload)
		});
		if (!response.ok) {
			let error = "AI service is temporarily unavailable.";
			try { error = (await response.json()).error || error; } catch { /* safe generic error */ }
			throw new Error(error);
		}
		const returnedConversation = response.headers.get("x-agentguard-conversation-id");
		if (returnedConversation) state.conversationId = returnedConversation;
		if (!response.body) throw new Error("AI response stream is unavailable.");
		const reader = response.body.getReader();
		const decoder = new TextDecoder();
		let buffer = "";
		let ended = false;
		while (!ended) {
			const chunk = await reader.read();
			buffer += decoder.decode(chunk.value || new Uint8Array(), { stream: !chunk.done }).replace(/\r\n/g, "\n");
			const events = buffer.split("\n\n");
			buffer = events.pop() || "";
			if (chunk.done && buffer.trim()) events.push(buffer);
			for (const raw of events) {
				const data = raw.split("\n").filter(line => line.startsWith("data:")).map(line => line.slice(5).trimStart()).join("\n");
				if (data === "[DONE]") { ended = true; break; }
				if (!data) continue;
				try {
					const content = readStreamContent(JSON.parse(data));
					if (content) {
						assistantText += content;
						assistantNode.textContent = assistantText;
						byId("chat-messages").scrollTop = byId("chat-messages").scrollHeight;
					}
				} catch {
					throw new Error("The AI service returned an invalid response.");
				}
			}
			if (chunk.done) ended = true;
		}
		if (assistantText) state.chatMessages.push({ role: "assistant", content: assistantText });
		setNotice("chat-status", "Defensive guidance only; verify critical findings independently.");
		await loadChatHistory();
	} catch (error) {
		assistantNode.textContent = error.message || "AI service is temporarily unavailable.";
		setNotice("chat-status", error.message || "AI service is temporarily unavailable.", "error");
		state.chatMessages.pop();
	} finally {
		button.disabled = false;
		input.disabled = false;
		input.focus();
	}
}

async function handleInvitation() {
	if (!state.invitationToken) return;
	try {
		const result = await api("/api/invitations/accept", "POST", { token: state.invitationToken });
		state.invitationToken = null;
		history.replaceState(null, "", "/");
		state.organizationId = result.organizationId;
		setNotice("workspace-message", "Invitation accepted.", "success");
		await loadOrganizations();
	} catch (error) {
		setNotice("workspace-message", error.message, "error");
	}
}

function showOneTimeSecret(targetId, title, value) {
	const target = byId(targetId);
	target.replaceChildren(
		node("h3", "", title),
		node("pre", "", value),
		node("p", "muted", "Copy this value now. It will not be shown again.")
	);
	target.hidden = false;
}

async function loadSessions() {
	const target = byId("session-list");
	try {
		const result = await api("/api/account/sessions");
		target.replaceChildren();
		for (const session of result.sessions) {
			const card = node("article", "item");
			card.append(
				node("h3", "", session.current ? "Current session" : "Signed-in session"),
				node("p", "muted", `Created ${new Date(session.created_at * 1000).toLocaleString()} · expires ${new Date(session.expires_at * 1000).toLocaleString()}`)
			);
			if (!session.current) {
				const revoke = node("button", "danger", "Revoke session");
				revoke.type = "button";
				revoke.addEventListener("click", async () => {
					if (!window.confirm("Revoke this session?")) return;
					try {
						await api(`/api/account/sessions/${encodeURIComponent(session.id)}`, "DELETE", { confirm: true });
						setNotice("password-message", "Session revoked.", "success");
						await loadSessions();
					} catch (error) { setNotice("password-message", error.message, "error"); }
				});
				card.append(revoke);
			}
			target.append(card);
		}
		if (!result.sessions.length) target.append(node("p", "muted", "No active sessions."));
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadAccountSecurity() {
	try {
		const mfa = await api("/api/account/mfa");
		byId("mfa-status").textContent = `MFA is ${mfa.enabled ? "enabled" : "disabled"} · ${mfa.recoveryCodesRemaining} unused recovery codes · step-up ${mfa.stepUpValid ? "valid" : "needs verification"}`;
		byId("mfa-setup-form").hidden = mfa.enabled;
		byId("mfa-disable-form").hidden = !mfa.enabled;
		byId("mfa-recovery-form").hidden = !mfa.enabled;
		if (mfa.enabled) {
			byId("mfa-confirm-form").hidden = true;
			byId("mfa-setup-details").hidden = true;
		}
		byId("security-status").textContent = `Credential encryption key: ${mfa.encryptionConfigured ? "configured" : "not configured"} · step-up window: 15 minutes`;
	} catch (error) {
		setNotice("mfa-message", error.message, "error");
	}
	await loadSessions();
}

async function loadEnterpriseStatus() {
	if (!state.organizationId) return;
	try {
		const [status, governance] = await Promise.all([
			api(`/api/orgs/${encodeURIComponent(state.organizationId)}/security/status`),
			api(`/api/orgs/${encodeURIComponent(state.organizationId)}/governance`)
		]);
		const statusTarget = byId("enterprise-status");
		statusTarget.replaceChildren();
		const items = [
			["MFA (your account)", status.mfa.userEnabled ? "enabled" : "disabled"],
			["Credential encryption key", status.encryptionConfigured ? "configured" : "not configured"],
			["Audit archive signing", status.archiveSigningConfigured ? "configured" : "not configured"],
			["AI provider", `${status.ai.provider}${status.ai.gatewayConfigured ? " (AI Gateway configured)" : " (Workers AI)"}`],
			["SSO (OIDC)", status.sso.configured ? `${status.sso.enabled ? "enabled" : "disabled"} (${status.sso.providerName || "provider"})` : "not configured"],
			["SCIM", `${status.scim.activeTokens} active token(s)`],
			["API keys", `${status.apiKeys.active} active key(s)`],
			["SIEM", status.siem.configured ? `${status.siem.enabled ? "enabled" : "disabled"} · last status: ${status.siem.lastStatus || "none"}` : "not configured"],
			["Outbox", `${status.outbox.pending} pending · ${status.outbox.deadLetter} dead-letter · ${status.outbox.delivered} delivered · ${status.outbox.skipped} skipped`],
			["Monitoring", `${status.monitoring?.assets ?? 0} asset(s) · ${status.monitoring?.activeIncidents ?? 0} active incident(s)`],
			["Retention", `assessments ${status.retention.assessmentDays} days · chat ${status.retention.chatDays} days · monitoring ${status.retention.monitoringDays ?? 90} days`],
			["Scheduled maintenance", status.scheduledMaintenance ? "enabled (every 15 minutes)" : "disabled"]
		];
		for (const [label, value] of items) {
			const card = node("article", "item");
			card.append(node("h3", "", label), node("p", "muted", value));
			statusTarget.append(card);
		}
		const governanceTarget = byId("governance-status");
		const counts = governance.counts;
		governanceTarget.replaceChildren(node("p", "muted", `Data inventory: ${counts.members} members · ${counts.pendingInvitations} pending invitations · ${counts.assessments} assessments · ${counts.chatConversations} chat conversations · ${counts.auditLogs} audit events · ${counts.auditArchives} audit archives · ${counts.monitoringAssets ?? 0} monitored assets · ${counts.monitoringObservations ?? 0} monitoring observations · ${counts.scimGroups ?? 0} SCIM groups`));
	} catch (error) {
		setNotice("enterprise-message", error.message, "error");
	}
}

async function loadApiKeys() {
	if (!state.organizationId) return;
	const target = byId("api-key-list");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/api-keys`);
		target.replaceChildren();
		if (!result.apiKeys.length) target.append(node("p", "muted", "No API keys yet."));
		for (const key of result.apiKeys) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${key.name} · ${key.status}`),
				node("p", "muted", `Prefix agk_${key.key_prefix} · scopes: ${key.scopes.join(", ")}`),
				node("p", "muted", `Expires ${new Date(key.expires_at * 1000).toLocaleString()}${key.last_used_at ? ` · last used ${new Date(key.last_used_at * 1000).toLocaleString()}` : " · never used"}`)
			);
			if (key.status === "active") {
				const actions = node("div", "row");
				const rotate = node("button", "secondary", "Rotate");
				rotate.type = "button";
				rotate.addEventListener("click", async () => {
					if (!window.confirm("Rotate this API key? The old token stops working immediately.")) return;
					try {
						const rotated = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/api-keys/${encodeURIComponent(key.id)}/rotate`, "POST", { expiresInDays: 90 });
						showOneTimeSecret("api-key-created", "Rotated API key token", rotated.token);
						setNotice("api-key-message", "API key rotated.", "success");
						await loadApiKeys();
					} catch (error) { setNotice("api-key-message", error.message, "error"); }
				});
				const revoke = node("button", "danger", "Revoke");
				revoke.type = "button";
				revoke.addEventListener("click", async () => {
					if (!window.confirm("Revoke this API key permanently?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/api-keys/${encodeURIComponent(key.id)}`, "DELETE", { confirm: true });
						setNotice("api-key-message", "API key revoked.", "success");
						await loadApiKeys();
						await loadEnterpriseStatus();
					} catch (error) { setNotice("api-key-message", error.message, "error"); }
				});
				actions.append(rotate, revoke);
				card.append(actions);
			}
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadSso() {
	if (!state.organizationId) return;
	const form = byId("sso-form");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/sso`);
		byId("sso-disable-button").hidden = !result.configured;
		if (!result.configured) {
			byId("sso-status").textContent = `Callback URL: ${location.origin}${result.callbackPath}`;
			return;
		}
		const config = result.config;
		form.elements.providerName.value = config.providerName || "";
		form.elements.issuer.value = config.issuer || "";
		form.elements.clientId.value = config.clientId || "";
		form.elements.clientSecret.value = "";
		form.elements.scopes.value = config.scopes || "openid profile email";
		form.elements.defaultRole.value = config.defaultRole || "viewer";
		form.elements.autoProvision.checked = Boolean(config.autoProvision);
		form.elements.enabled.checked = Boolean(config.enabled);
		byId("sso-status").textContent = `SSO ${config.enabled ? "enabled" : "disabled"} · auto-provision ${config.autoProvision ? "on" : "off"} · callback ${location.origin}${result.callbackPath}`;
	} catch (error) {
		setNotice("sso-message", error.message, "error");
	}
}

async function loadSaml() {
	if (!state.organizationId) return;
	const form = byId("saml-form");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/saml`);
		byId("saml-disable-button").hidden = !result.configured;
		form.elements.idpCertificate.required = !result.configured;
		if (!result.configured) {
			byId("saml-status").textContent = `Assertion Consumer Service (ACS) URL: ${location.origin}${result.callbackPath}`;
			return;
		}
		const config = result.config;
		form.elements.providerName.value = config.providerName || "";
		form.elements.idpEntityId.value = config.idpEntityId || "";
		form.elements.ssoUrl.value = config.ssoUrl || "";
		form.elements.idpCertificate.value = "";
		form.elements.idpCertificate.placeholder = `Current certificate SHA-256 fingerprint: ${config.certificateFingerprint}`;
		form.elements.defaultRole.value = config.defaultRole || "viewer";
		form.elements.autoProvision.checked = Boolean(config.autoProvision);
		form.elements.enabled.checked = Boolean(config.enabled);
		byId("saml-status").textContent = `SAML ${config.enabled ? "enabled" : "disabled"} · auto-provision ${config.autoProvision ? "on" : "off"} · ACS ${location.origin}${result.callbackPath}${result.metadataPath ? ` · metadata ${location.origin}${result.metadataPath}` : ""}`;
	} catch (error) {
		setNotice("saml-message", error.message, "error");
	}
}

async function loadContract() {
	if (!state.organizationId) return;
	const form = byId("contract-form");
	const canConfigure = state.role === "owner";
	form.hidden = !canConfigure;
	byId("contract-remove-button").hidden = !canConfigure;
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/contract`);
		const statusTarget = byId("contract-status");
		const usage = result.usage;
		const describe = metric => `${metric.used}${metric.limit === null ? " / unlimited" : ` / ${metric.limit}`}`;
		if (!result.configured) {
			statusTarget.textContent = `No enterprise contract configured. Unlimited compatibility mode. Seats ${usage.metrics.seats.used} · assets ${usage.metrics.assets.used} · monthly assessments ${usage.metrics.assessments.used} · monthly monitoring observations ${usage.metrics.monitoringObservations.used}. ${result.payment.note}`;
			return;
		}
		const contract = result.contract;
		form.elements.contractReference.value = contract.contractReference || "";
		form.elements.planCode.value = contract.planCode;
		form.elements.status.value = contract.status;
		form.elements.seatLimit.value = contract.limits.seats;
		form.elements.assetLimit.value = contract.limits.assets;
		form.elements.assessmentMonthlyLimit.value = contract.limits.assessmentsMonthly;
		form.elements.observationMonthlyLimit.value = contract.limits.monitoringObservationsMonthly;
		form.elements.billingContactEmail.value = contract.billingContactEmail || "";
		form.elements.billingNotes.value = contract.billingNotes || "";
		byId("contract-remove-button").disabled = false;
		statusTarget.textContent = `${contract.planName} (${contract.planCode}) · ${contract.status} · ref ${contract.contractReference} · seats ${describe(usage.metrics.seats)} · assets ${describe(usage.metrics.assets)} · monthly assessments ${describe(usage.metrics.assessments)} · monthly monitoring observations ${describe(usage.metrics.monitoringObservations)}. ${result.payment.note}`;
	} catch (error) {
		setNotice("contract-message", error.message, "error");
	}
}

async function loadScimTokens() {
	if (!state.organizationId) return;
	byId("scim-base-url").textContent = `${location.origin}/scim/v2/${encodeURIComponent(state.organizationId)}`;
	const target = byId("scim-token-list");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-tokens`);
		target.replaceChildren();
		if (!result.tokens.length) target.append(node("p", "muted", "No SCIM tokens yet."));
		for (const token of result.tokens) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${token.name} · ${token.status}`),
				node("p", "muted", `Prefix ags_${token.token_prefix} · role ${token.role} · created ${new Date(token.created_at * 1000).toLocaleString()}${token.last_used_at ? ` · last used ${new Date(token.last_used_at * 1000).toLocaleString()}` : ""}`)
			);
			if (!token.revoked_at) {
				const revoke = node("button", "danger", "Revoke");
				revoke.type = "button";
				revoke.addEventListener("click", async () => {
					if (!window.confirm("Revoke this SCIM token permanently?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-tokens/${encodeURIComponent(token.id)}`, "DELETE", { confirm: true });
						setNotice("scim-message", "SCIM token revoked.", "success");
						await loadScimTokens();
						await loadEnterpriseStatus();
					} catch (error) { setNotice("scim-message", error.message, "error"); }
				});
				card.append(revoke);
			}
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadScimGroups() {
	if (!state.organizationId) return;
	const target = byId("scim-groups-list");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-groups`);
		target.replaceChildren();
		if (!result.groups.length) {
			target.append(node("p", "muted", "No SCIM groups provisioned yet."));
			return;
		}
		for (const group of result.groups) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${group.display_name || group.group_id}`),
				node("p", "muted", `${group.member_count} member(s) · mapped role: ${group.role || "none (base role)"}`)
			);
			if (group.external_id) card.append(node("p", "muted", `External ID: ${group.external_id}`));
			const form = document.createElement("form");
			form.className = "row";
			const label = document.createElement("label");
			label.textContent = "Role";
			const select = document.createElement("select");
			select.name = "role";
			for (const role of (result.assignableRoles || ["admin", "analyst", "viewer"])) {
				const option = document.createElement("option");
				option.value = role;
				option.textContent = role;
				if (group.role === role) option.selected = true;
				select.append(option);
			}
			label.append(select);
			form.append(label);
			const saveButton = node("button", "secondary fixed", "Save mapping");
			saveButton.type = "button";
			saveButton.addEventListener("click", async () => {
				try {
					await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-groups/${encodeURIComponent(group.group_id)}/role-mapping`, "PUT", { role: select.value });
					setNotice("scim-groups-message", `Role mapping saved for ${group.display_name || group.group_id}.`, "success");
					await loadScimGroups();
					await loadMembers();
				} catch (error) { setNotice("scim-groups-message", error.message, "error"); }
			});
			form.append(saveButton);
			if (group.role) {
				const removeButton = node("button", "danger fixed", "Remove mapping");
				removeButton.type = "button";
				removeButton.addEventListener("click", async () => {
					if (!window.confirm(`Remove role mapping for ${group.display_name || group.group_id}?`)) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-groups/${encodeURIComponent(group.group_id)}/role-mapping`, "DELETE", { confirm: true });
						setNotice("scim-groups-message", `Role mapping removed for ${group.display_name || group.group_id}.`, "success");
						await loadScimGroups();
						await loadMembers();
					} catch (error) { setNotice("scim-groups-message", error.message, "error"); }
				});
				form.append(removeButton);
			}
			card.append(form);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadSiem() {
	if (!state.organizationId) return;
	const form = byId("siem-form");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/siem`);
		byId("siem-test-button").disabled = !result.configured;
		byId("siem-remove-button").disabled = !result.configured;
		if (!result.configured) {
			byId("siem-status").textContent = "SIEM webhook is not configured.";
			return;
		}
		const siem = result.siem;
		form.elements.url.value = siem.url || "";
		form.elements.secret.value = "";
		form.elements.subscribedEvents.value = (siem.subscribedEvents || ["*"]).join(", ");
		form.elements.enabled.checked = Boolean(siem.enabled);
		byId("siem-status").textContent = `SIEM ${siem.enabled ? "enabled" : "disabled"} · signing secret configured · last status: ${siem.last_status || "none"}${siem.last_delivery_at ? ` · last delivery ${new Date(siem.last_delivery_at * 1000).toLocaleString()}` : ""}`;
	} catch (error) {
		setNotice("siem-message", error.message, "error");
	}
}

async function loadOutbox() {
	if (!state.organizationId) return;
	const target = byId("outbox-list");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/security/outbox`);
		byId("outbox-status").textContent = `Pending ${result.counts.pending || 0} · delivered ${result.counts.delivered || 0} · skipped ${result.counts.skipped || 0} · dead-letter ${result.counts.dead_letter || 0} · SIEM ${result.siemConfigured ? "configured" : "not configured"}`;
		target.replaceChildren();
		if (!result.events.length) target.append(node("p", "muted", "No security events in the outbox."));
		for (const event of result.events) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${event.event_type} · ${event.status}`),
				node("p", "muted", `Created ${new Date(event.created_at * 1000).toLocaleString()} · attempts ${event.attempts}/${event.max_attempts}${event.last_error ? ` · last error: ${event.last_error}` : ""}${event.delivery_note ? ` · ${event.delivery_note}` : ""}`)
			);
			if (["dead_letter", "skipped"].includes(event.status)) {
				const actions = node("div", "row");
				const retry = node("button", "secondary", "Retry");
				retry.type = "button";
				retry.addEventListener("click", async () => {
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/security/outbox/${encodeURIComponent(event.id)}/retry`, "POST", { confirm: true });
						setNotice("outbox-message", "Event queued for retry.", "success");
						await loadOutbox();
					} catch (error) { setNotice("outbox-message", error.message, "error"); }
				});
				const discard = node("button", "danger", "Discard");
				discard.type = "button";
				discard.addEventListener("click", async () => {
					if (!window.confirm("Discard this outbox event?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/security/outbox/${encodeURIComponent(event.id)}`, "DELETE", { confirm: true });
						setNotice("outbox-message", "Event discarded.", "success");
						await loadOutbox();
					} catch (error) { setNotice("outbox-message", error.message, "error"); }
				});
				actions.append(retry, discard);
				card.append(actions);
			}
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

function assetStatusClass(status) {
	return ["critical", "warning", "healthy"].includes(status) ? `status-pill status-${status}` : "status-pill status-unknown";
}

async function showMonitoringIncident(incidentId) {
	const target = byId("monitoring-incident-detail");
	try {
		const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/incidents/${encodeURIComponent(incidentId)}`);
		target.replaceChildren();
		const incumbent = result.incident;
		target.append(node("h3", "", `Incident detail: ${incumbent.title}`), node("p", "muted", `${incumbent.asset_name || incumbent.asset_id} · ${incumbent.severity} · ${incumbent.status}`));
		if (!result.history.length) target.append(node("p", "muted", "No incident history yet."));
		for (const entry of result.history) {
			const card = node("article", "item");
			card.append(
				node("h3", "", `${entry.action} · ${new Date(entry.created_at * 1000).toLocaleString()}`),
				node("p", "muted", entry.note || "No note.")
			);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
}

async function loadMonitoring() {
	if (!state.organizationId) return;
	const canManage = state.role === "owner" || state.role === "admin";
	byId("monitoring-config-form").hidden = !canManage;
	byId("monitoring-asset-form").hidden = !canManage;
	const assetTarget = byId("monitoring-asset-list");
	const incidentTarget = byId("monitoring-incident-list");
	const historyTarget = byId("monitoring-incident-history");
	const observationTarget = byId("monitoring-history");
	try {
		const [status, incidentsData] = await Promise.all([
			api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/status`),
			api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/incidents`)
		]);
		byId("monitoring-config-form").elements.monitoringRetentionDays.value = status.retentionDays;
		byId("monitoring-status").textContent = `Assets ${status.counts.assets} · active incidents ${status.counts.activeIncidents} (${status.counts.openIncidents} open, ${status.counts.acknowledgedIncidents} acknowledged) · security status: ${status.counts.criticalAssets} critical, ${status.counts.warningAssets} warning, ${status.counts.healthyAssets} healthy, ${status.counts.unknownAssets} unknown · retention ${status.retentionDays} days`;

		assetTarget.replaceChildren();
		if (!status.assets.length) assetTarget.append(node("p", "muted", "No monitored assets yet."));
		for (const asset of status.assets) {
			const card = node("article", "item");
			const title = node("h3", "", asset.name);
			title.append(" ", node("span", assetStatusClass(asset.security_status), asset.security_status));
			card.append(title);
			const facts = node("div", "monitoring-facts");
			facts.append(
				node("span", "", `${asset.asset_type.replaceAll("_", " ")} · ${asset.environment} · ${asset.criticality} criticality · ${asset.state}`),
				node("span", "", `Last seen: ${asset.last_seen_at ? new Date(asset.last_seen_at * 1000).toLocaleString() : "never"}`),
				node("span", "", `Risk severity: ${asset.last_risk_severity || "none"}${asset.last_risk_score !== null ? ` · score ${asset.last_risk_score}` : ""}`),
				node("span", "", `Ingest token prefix: agm_${asset.ingest_token_prefix}`)
			);
			card.append(facts);
			if (asset.description) card.append(node("p", "muted", asset.description));
			if (canManage) {
				const actions = node("div", "monitoring-actions");
				const rotate = node("button", "secondary", "Rotate ingest token");
				rotate.type = "button";
				rotate.addEventListener("click", async () => {
					if (!window.confirm("Rotate this monitoring ingest token? The old token stops working immediately.")) return;
					try {
						const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/assets/${encodeURIComponent(asset.id)}/rotate-token`, "POST", {});
						showOneTimeSecret("monitoring-asset-created", "Monitoring ingest token (POST /api/monitoring/ingest)", result.ingestToken);
						setNotice("monitoring-message", "Ingest token rotated. Copy the new token now.", "success");
						await loadMonitoring();
					} catch (error) { setNotice("monitoring-message", error.message, "error"); }
				});
				const toggle = node("button", "secondary", asset.state === "active" ? "Pause asset" : "Resume asset");
				toggle.type = "button";
				toggle.addEventListener("click", async () => {
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/assets/${encodeURIComponent(asset.id)}`, "PATCH", { state: asset.state === "active" ? "paused" : "active" });
						setNotice("monitoring-message", asset.state === "active" ? "Asset paused. Ingest is rejected while paused." : "Asset resumed.", "success");
						await loadMonitoring();
					} catch (error) { setNotice("monitoring-message", error.message, "error"); }
				});
				const remove = node("button", "danger", "Delete asset");
				remove.type = "button";
				remove.addEventListener("click", async () => {
					if (!window.confirm("Delete this monitored asset, its observations, and its incidents?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/assets/${encodeURIComponent(asset.id)}`, "DELETE", { confirm: true });
						setNotice("monitoring-message", "Monitoring asset deleted.", "success");
						await loadMonitoring();
						await loadEnterpriseStatus();
					} catch (error) { setNotice("monitoring-message", error.message, "error"); }
				});
				actions.append(rotate, toggle, remove);
				card.append(actions);
			}
			assetTarget.append(card);
		}

		const renderIncident = (incident, target) => {
			const card = node("article", "item");
			const title = node("h3", "", incident.title);
			title.append(" ", node("span", assetStatusClass(incident.severity === "high" ? "critical" : "warning"), `${incident.severity} · ${incident.status}`));
			card.append(title);
			const facts = node("div", "monitoring-facts");
			facts.append(
				node("span", "", `Asset: ${incident.asset_name || incident.asset_id}`),
				node("span", "", `First seen: ${new Date(incident.first_seen_at * 1000).toLocaleString()}`),
				node("span", "", `Last seen: ${new Date(incident.last_seen_at * 1000).toLocaleString()}`),
				node("span", "", `Observations: ${incident.observation_count}`),
				node("span", "", `Rule: ${incident.dedupe_key}`)
			);
			card.append(facts, node("p", "muted", incident.description));
			const actions = node("div", "monitoring-actions");
			const detail = node("button", "secondary", "View history");
			detail.type = "button";
			detail.addEventListener("click", () => showMonitoringIncident(incident.id));
			actions.append(detail);
			if (canManage && incident.status === "open") {
				const acknowledge = node("button", "secondary", "Acknowledge");
				acknowledge.type = "button";
				acknowledge.addEventListener("click", async () => {
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/incidents/${encodeURIComponent(incident.id)}/acknowledge`, "POST", {});
						setNotice("monitoring-message", "Incident acknowledged.", "success");
						await loadMonitoring();
						await showMonitoringIncident(incident.id);
					} catch (error) { setNotice("monitoring-message", error.message, "error"); }
				});
				actions.append(acknowledge);
			}
			if (canManage && incident.status !== "resolved") {
				const resolve = node("button", "danger", "Resolve");
				resolve.type = "button";
				resolve.addEventListener("click", async () => {
					if (!window.confirm("Resolve this monitoring incident?")) return;
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/incidents/${encodeURIComponent(incident.id)}/resolve`, "POST", { confirm: true });
						setNotice("monitoring-message", "Incident resolved.", "success");
						await loadMonitoring();
						await showMonitoringIncident(incident.id);
					} catch (error) { setNotice("monitoring-message", error.message, "error"); }
				});
				actions.append(resolve);
			}
			card.append(actions);
			target.append(card);
		};

		const active = incidentsData.incidents.filter(incident => incident.status !== "resolved");
		const resolved = incidentsData.incidents.filter(incident => incident.status === "resolved");
		incidentTarget.replaceChildren();
		if (!active.length) incidentTarget.append(node("p", "muted", "No active incidents."));
		for (const incident of active) renderIncident(incident, incidentTarget);
		historyTarget.replaceChildren();
		if (!resolved.length) historyTarget.append(node("p", "muted", "No resolved incidents yet."));
		for (const incident of resolved) renderIncident(incident, historyTarget);

		observationTarget.replaceChildren();
		if (!status.history.length) observationTarget.append(node("p", "muted", "No observations received yet."));
		for (const observation of status.history) {
			const card = node("article", "item");
			const title = node("h3", "", `${observation.outcome.replaceAll("_", " ")} · ${observation.severity}`);
			if (observation.risk_changed) title.append(" ", node("span", "status-pill status-warning", "risk changed"));
			card.append(
				title,
				node("p", "muted", `${new Date(observation.observed_at * 1000).toLocaleString()} · ${observation.observation_type} · risk score ${observation.risk_score} · ${observation.finding_count} finding(s) · source ${observation.source}`),
				node("p", "", observation.summary)
			);
			observationTarget.append(card);
		}
	} catch (error) {
		byId("monitoring-status").textContent = error.message;
		assetTarget.replaceChildren(node("p", "notice error", error.message));
	}
}


function aiList(value) {
	return Array.isArray(value) ? value : [];
}

function aiCommaValues(value) {
	return String(value || "").split(",").map(item => item.trim()).filter(Boolean).slice(0, 50);
}

function aiTime(value) {
	const timestamp = Number(value);
	return Number.isFinite(timestamp) && timestamp > 0 ? new Date(timestamp * 1000).toLocaleString() : "Not recorded";
}

function aiErrorText(error) {
	return error && typeof error.message === "string" ? error.message : "Request failed.";
}

async function loadAiAssetDetail(assetId) {
	const target = byId("ai-asset-detail");
	try {
		const result = await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/assets/" + encodeURIComponent(assetId));
		target.replaceChildren();
		const asset = result.asset;
		const card = node("article", "item");
		card.append(
			node("h3", "", "Asset details: " + asset.name),
			node("p", "muted", asset.assetKind + " · " + asset.environment + " · " + asset.riskSeverity + " risk · score " + asset.riskScore),
			node("p", "", "Vendor: " + (asset.vendor || "Not supplied")),
			node("p", "", "Data classes: " + (asset.dataClasses || []).join(", ")),
			node("p", "", "Capabilities: " + (asset.capabilities || []).join(", ")),
			node("p", "muted", "Open incidents: " + result.openIncidents)
		);
		for (const finding of aiList(result.findings)) {
			const findingCard = node("div", "item");
			findingCard.append(
				node("strong", "", finding.ruleId + " · " + finding.severity),
				node("p", "", finding.title),
				node("p", "muted", finding.evidence),
				node("p", "", "Recommendation: " + finding.recommendation)
			);
			card.append(findingCard);
		}
		target.append(card);
	} catch (error) {
		target.replaceChildren(node("p", "notice error", aiErrorText(error)));
	}
}

async function showAiIncidentForensics(incidentId) {
	const target = byId("ai-incident-detail");
	try {
		const result = await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/incidents/" + encodeURIComponent(incidentId) + "/forensics");
		target.replaceChildren();
		target.append(node("h3", "", "Incident forensic bundle"));
		target.append(node("pre", "muted", JSON.stringify(result, null, 2)));
	} catch (error) {
		target.replaceChildren(node("p", "notice error", aiErrorText(error)));
	}
}

async function loadAiSecurity() {
	if (!state.organizationId) return;
	const base = "/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/";
	const canManage = state.role !== "viewer";
	const canEnforce = state.role === "owner" || state.role === "admin";
	for (const id of ["ai-asset-form", "ai-mcp-form", "ai-policy-form", "ai-approval-request-form"]) byId(id).hidden = !canManage;
	byId("ai-asset-approval-field").hidden = !canEnforce;

	const targets = [
		["ai-security-status", base + "status"],
		["ai-security-assets", base + "assets?limit=100"],
		["ai-security-shadow", base + "shadow"],
		["ai-security-findings", base + "findings?status=open"],
		["ai-security-mcp", base + "mcp"],
		["ai-security-policies", base + "policies"],
		["ai-security-incidents", base + "incidents?active=true&limit=100"],
		["ai-security-inspections", base + "inspections?limit=30"],
		["ai-security-traces", base + "traces?limit=30"],
		["ai-security-approvals", base + "approvals?status=pending"],
		["ai-security-gateway", base + "gateway"]
	];
	const loaded = {};
	await Promise.all(targets.map(async item => {
		try {
			loaded[item[0]] = await api(item[1]);
		} catch (error) {
			loaded[item[0]] = { loadError: aiErrorText(error) };
		}
	}));

	const summary = byId("ai-security-summary");
	summary.replaceChildren();
	const status = loaded["ai-security-status"];
	if (status && !status.loadError) {
		const s = status;
		const stats = [
			"AI assets: " + s.assets.total + " (" + s.assets.shadow + " shadow)",
			"High-risk assets: " + s.assets.highRisk,
			"Open findings: " + s.findings.open + " (" + s.findings.high + " high)",
			"Active incidents: " + s.incidents.active + " (" + s.incidents.high + " high)",
			"Inspections, 24h: " + s.inspections24h.total + " (" + s.inspections24h.flagged + " flagged)",
			"MCP pending: " + s.mcpServers.pendingApproval,
			"Pending approvals: " + s.pendingApprovals,
			"Gateway mode: " + s.gateway.mode + (s.gateway.allowBlocking ? " · blocking authorized" : " · advisory only"),
			"Overall severity: " + s.overallSeverity
		];
		for (const stat of stats) summary.append(node("span", "status-pill", stat));
	} else {
		summary.append(node("p", "notice error", status?.loadError || "AI security status unavailable."));
	}

	const assetsTarget = byId("ai-asset-list");
	const assetsData = loaded["ai-security-assets"];
	assetsTarget.replaceChildren();
	if (assetsData.loadError) assetsTarget.append(node("p", "notice error", assetsData.loadError));
	else if (!aiList(assetsData.assets).length) assetsTarget.append(node("p", "muted", "No AI inventory assets registered."));
	for (const asset of aiList(assetsData.assets)) {
		const card = node("article", "item");
		card.append(
			node("h3", "", asset.name + " · " + asset.riskSeverity + " · " + asset.riskScore + "/100"),
			node("p", "muted", asset.assetKind.replaceAll("_", " ") + " · " + asset.environment + " · " + (asset.sanctioned ? "organization-approved" : "shadow / unapproved") + " · " + asset.state),
			node("p", "", "Vendor: " + (asset.vendor || "Not supplied") + " · Source: " + asset.discoverySource),
			node("p", "muted", "Data classes: " + (asset.dataClasses || []).join(", ") + " · Capabilities: " + (asset.capabilities || []).join(", ")),
			node("p", "muted", "Last seen: " + aiTime(asset.lastSeenAt))
		);
		const actions = node("div", "row");
		const details = node("button", "secondary", "View findings");
		details.type = "button";
		details.addEventListener("click", () => loadAiAssetDetail(asset.id));
		actions.append(details);
		if (canManage) {
			const assess = node("button", "secondary", "Reassess posture");
			assess.type = "button";
			assess.addEventListener("click", async () => {
				try {
					const result = await api(base + "assets/" + encodeURIComponent(asset.id) + "/assess", "POST", {});
					setNotice("ai-security-message", "Assessment completed: " + result.riskSeverity + " risk, " + result.openFindings + " open finding(s).", "success");
					await loadAiSecurity();
					await loadAiAssetDetail(asset.id);
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
				}
			});
			const approve = node("button", "secondary", asset.sanctioned ? "Mark as unapproved" : "Approve asset");
			approve.type = "button";
			approve.addEventListener("click", async () => {
				const next = !asset.sanctioned;
				if (!window.confirm((next ? "Approve " : "Mark as unapproved ") + asset.name + "?")) return;
				try {
					await api(base + "assets/" + encodeURIComponent(asset.id), "PATCH", { sanctioned: next });
					setNotice("ai-security-message", next ? "Asset approved." : "Asset marked as unapproved.", "success");
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
				}
			});
			actions.append(assess, approve);
			const remove = node("button", "danger", "Delete asset");
			remove.type = "button";
			remove.addEventListener("click", async () => {
				if (!window.confirm("Delete this AI inventory asset and its related findings?")) return;
				try {
					await api(base + "assets/" + encodeURIComponent(asset.id), "DELETE", { confirm: true });
					setNotice("ai-security-message", "AI asset deleted.", "success");
					byId("ai-asset-detail").replaceChildren();
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error), "error");
				}
			});
			actions.append(remove);
		}
		card.append(actions);
		assetsTarget.append(card);
	}

	const shadow = loaded["ai-security-shadow"];
	if (!shadow.loadError) {
		const shadowText = "Inventory total: " + shadow.total + " · Shadow AI: " + shadow.shadowTotal + " · High-risk shadow AI: " + shadow.shadowHighRisk;
		summary.append(node("p", "muted", shadowText));
	}

	const findingsTarget = byId("ai-findings-list");
	const findingsData = loaded["ai-security-findings"];
	findingsTarget.replaceChildren();
	if (findingsData.loadError) findingsTarget.append(node("p", "notice error", findingsData.loadError));
	else if (!aiList(findingsData.findings).length) findingsTarget.append(node("p", "muted", "No open AI security findings."));
	for (const finding of aiList(findingsData.findings)) {
		const card = node("article", "item");
		card.append(node("h3", "", finding.title + " · " + finding.severity), node("p", "muted", finding.ruleId + " · " + finding.category), node("p", "", finding.evidence), node("p", "", "Recommendation: " + finding.recommendation));
		findingsTarget.append(card);
	}

	const mcpTarget = byId("ai-mcp-list");
	const mcpData = loaded["ai-security-mcp"];
	mcpTarget.replaceChildren();
	if (mcpData.loadError) mcpTarget.append(node("p", "notice error", mcpData.loadError));
	else if (!aiList(mcpData.mcpServers).length) mcpTarget.append(node("p", "muted", "No MCP servers registered."));
	for (const server of aiList(mcpData.mcpServers)) {
		const card = node("article", "item");
		card.append(
			node("h3", "", server.name + " · " + server.approvalStatus),
			node("p", "muted", server.transport + " · " + server.endpoint + " · risk " + server.riskScore),
			node("p", "", "Authentication required: " + (server.authRequired ? "yes" : "no")),
			node("p", "muted", "Declared tools: " + (server.tools || []).join(", ") + " · Approved tools: " + (server.approvedTools || []).join(", ")),
			node("p", "muted", "Data classes: " + (server.dataClasses || []).join(", "))
		);
		if (canEnforce) {
			const action = node("button", "secondary", server.approvalStatus === "approved" ? "Revoke approval" : "Approve declared tools");
			action.type = "button";
			action.addEventListener("click", async () => {
				const next = server.approvalStatus === "approved" ? "revoked" : "approved";
				if (!window.confirm((next === "approved" ? "Approve" : "Revoke") + " this MCP server?")) return;
				try {
					await api(base + "mcp/" + encodeURIComponent(server.id), "PATCH", {
						approvalStatus: next,
						approvedTools: next === "approved" ? server.tools : []
					});
					setNotice("ai-security-message", "MCP approval status updated.", "success");
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error) + " Verify your identity when step-up is required.", "error");
				}
			});
			card.append(action);
		}
		mcpTarget.append(card);
	}

	const policyTarget = byId("ai-policy-list");
	const policyData = loaded["ai-security-policies"];
	policyTarget.replaceChildren();
	if (policyData.loadError) policyTarget.append(node("p", "notice error", policyData.loadError));
	else if (!aiList(policyData.policies).length) policyTarget.append(node("p", "muted", "No AI policies configured."));
	for (const policy of aiList(policyData.policies)) {
		const card = node("article", "item");
		card.append(node("h3", "", policy.name + " · " + (policy.enabled ? "enabled" : "disabled")), node("p", "muted", policy.policyType + " · " + policy.enforcementMode + " · " + policy.severity), node("p", "", policy.description || "No description."));
		if (canManage) {
			const actions = node("div", "row");
			const toggle = node("button", "secondary", policy.enabled ? "Disable policy" : "Enable policy");
			toggle.type = "button";
			toggle.addEventListener("click", async () => {
				try {
					await api(base + "policies/" + encodeURIComponent(policy.id), "PATCH", { enabled: !policy.enabled });
					setNotice("ai-security-message", "Policy status updated.", "success");
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error), "error");
				}
			});
			const remove = node("button", "danger", "Delete policy");
			remove.type = "button";
			remove.addEventListener("click", async () => {
				if (!window.confirm("Delete this AI policy?")) return;
				try {
					await api(base + "policies/" + encodeURIComponent(policy.id), "DELETE", { confirm: true });
					setNotice("ai-security-message", "Policy deleted.", "success");
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error), "error");
				}
			});
			actions.append(toggle, remove);
			card.append(actions);
		}
		policyTarget.append(card);
	}

	const incidentTarget = byId("ai-incidents-list");
	const incidentData = loaded["ai-security-incidents"];
	incidentTarget.replaceChildren();
	if (incidentData.loadError) incidentTarget.append(node("p", "notice error", incidentData.loadError));
	else if (!aiList(incidentData.incidents).length) incidentTarget.append(node("p", "muted", "No active AI security incidents."));
	for (const incident of aiList(incidentData.incidents)) {
		const card = node("article", "item");
		card.append(node("h3", "", incident.title + " · " + incident.severity + " · " + incident.status), node("p", "muted", incident.category + " · risk " + incident.riskScore + " · occurrences " + incident.occurrenceCount), node("p", "", incident.description), node("p", "muted", "First seen: " + aiTime(incident.firstSeenAt) + " · Last seen: " + aiTime(incident.lastSeenAt)));
		const actions = node("div", "row");
		const forensics = node("button", "secondary", "View forensic bundle");
		forensics.type = "button";
		forensics.addEventListener("click", () => showAiIncidentForensics(incident.id));
		actions.append(forensics);
		if (canManage) {
			const investigate = node("button", "secondary", "Add investigation note");
			investigate.type = "button";
			investigate.addEventListener("click", async () => {
				const note = window.prompt("Add a note to the incident timeline:");
				if (note === null) return;
				if (!note.trim()) {
					setNotice("ai-security-message", "Enter an investigation note.", "error");
					return;
				}
				try {
					await api(base + "incidents/" + encodeURIComponent(incident.id) + "/investigate", "POST", { note: note.trim().slice(0, 1000) });
					setNotice("ai-security-message", "Investigation note saved.", "success");
					await loadAiSecurity();
				} catch (error) {
					setNotice("ai-security-message", aiErrorText(error) + " Verify your identity when step-up is required.", "error");
				}
			});
			actions.append(investigate);
		}
		card.append(actions);
		incidentTarget.append(card);
	}

	const inspectionTarget = byId("ai-inspections-list");
	const inspectionData = loaded["ai-security-inspections"];
	inspectionTarget.replaceChildren();
	if (inspectionData.loadError) inspectionTarget.append(node("p", "notice error", inspectionData.loadError));
	else if (!aiList(inspectionData.inspections).length) inspectionTarget.append(node("p", "muted", "No runtime inspections received."));
	for (const inspection of aiList(inspectionData.inspections)) {
		const card = node("article", "item");
		card.append(node("h3", "", inspection.direction + " · " + inspection.severity + " · " + inspection.riskScore + "/100"), node("p", "muted", (inspection.detectedCategories || []).join(", ") + " · policy: " + inspection.policyDecision + " · " + aiTime(inspection.createdAt)), node("p", "", inspection.redactedExcerpt || "No excerpt."));
		inspectionTarget.append(card);
	}

	const traceTarget = byId("ai-traces-list");
	const traceData = loaded["ai-security-traces"];
	traceTarget.replaceChildren();
	if (traceData.loadError) traceTarget.append(node("p", "notice error", traceData.loadError));
	else if (!aiList(traceData.traces).length) traceTarget.append(node("p", "muted", "No workflow traces received."));
	for (const trace of aiList(traceData.traces)) {
		const card = node("article", "item");
		card.append(node("h3", "", trace.intentAlignment + " · " + trace.riskSeverity), node("p", "muted", trace.intent), node("p", "", "Steps: " + trace.stepCount + " · tool calls: " + trace.toolCallCount + " · " + aiTime(trace.startedAt)));
		const detail = node("button", "secondary", "View trace steps");
		detail.type = "button";
		detail.addEventListener("click", async () => {
			try {
				const result = await api(base + "traces/" + encodeURIComponent(trace.id));
				const detailCard = node("pre", "muted", JSON.stringify(result.trace, null, 2));
				card.append(detailCard);
				detail.disabled = true;
			} catch (error) {
				setNotice("ai-security-message", aiErrorText(error), "error");
			}
		});
		card.append(detail);
		traceTarget.append(card);
	}

	const approvalsTarget = byId("ai-approvals-list");
	const approvalData = loaded["ai-security-approvals"];
	approvalsTarget.replaceChildren();
	if (approvalData.loadError) approvalsTarget.append(node("p", "notice error", approvalData.loadError));
	else if (!aiList(approvalData.approvals).length) approvalsTarget.append(node("p", "muted", "No pending human approvals."));
	for (const approval of aiList(approvalData.approvals)) {
		const card = node("article", "item");
		card.append(node("h3", "", approval.action + " · " + approval.targetType), node("p", "muted", approval.reason || "No reason supplied."), node("p", "", "Target: " + approval.targetId + " · requested " + aiTime(approval.requestedAt)));
		if (canEnforce) {
			const actions = node("div", "row");
			for (const decision of ["approved", "denied"]) {
				const button = node("button", decision === "approved" ? "secondary" : "danger", decision === "approved" ? "Approve request" : "Deny request");
				button.type = "button";
				button.addEventListener("click", async () => {
					const note = window.prompt("Decision note (required for audit context):");
					if (note === null) return;
					try {
						await api(base + "approvals/" + encodeURIComponent(approval.id) + "/decide", "POST", { decision, note: note.trim().slice(0, 1000) });
						setNotice("ai-security-message", "Approval decision recorded: " + decision + ".", "success");
						await loadAiSecurity();
					} catch (error) {
						setNotice("ai-security-message", aiErrorText(error) + " Verify your identity when step-up is required.", "error");
					}
				});
				actions.append(button);
			}
			card.append(actions);
		}
		approvalsTarget.append(card);
	}

	const gatewayTarget = byId("ai-gateway-status");
	const gatewayData = loaded["ai-security-gateway"];
	gatewayTarget.replaceChildren();
	if (gatewayData.loadError) gatewayTarget.append(node("p", "notice error", gatewayData.loadError));
	else {
		gatewayTarget.append(
			node("p", "status-pill", "Mode: " + gatewayData.gateway.mode),
			node("p", "muted", "MCP deny by default: " + gatewayData.gateway.mcpDenyByDefault + " · MCP authentication required: " + gatewayData.gateway.requireMcpAuth),
			node("p", "muted", "Blocking authorized: " + gatewayData.gateway.allowBlocking),
			node("p", "muted", gatewayData.boundary.note)
		);
	}
}

async function createAiAssetFromForm(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	const ownerEmail = String(values.get("ownerEmail") || "").trim();
	try {
		const payload = {
			name: values.get("name"),
			assetKind: values.get("assetKind"),
			environment: values.get("environment"),
			ownerEmail: ownerEmail || null,
			discoverySource: "manual",
			sanctioned: values.get("sanctioned") === "on",
			dataClasses: aiCommaValues(values.get("dataClasses")),
			capabilities: aiCommaValues(values.get("capabilities"))
		};
		const vendor = String(values.get("vendor") || "").trim();
		if (vendor) payload.vendor = vendor;
		await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/assets", "POST", payload);
		form.reset();
		setNotice("ai-security-message", "AI asset registered and initial posture assessment completed.", "success");
		await loadAiSecurity();
	} catch (error) {
		setNotice("ai-security-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
	}
}

async function createAiMcpFromForm(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	try {
		await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/mcp", "POST", {
			name: values.get("name"),
			endpoint: values.get("endpoint"),
			transport: values.get("transport"),
			authRequired: values.get("authRequired") === "on",
			tools: aiCommaValues(values.get("tools")),
			dataClasses: aiCommaValues(values.get("dataClasses"))
		});
		form.reset();
		form.elements.authRequired.checked = true;
		setNotice("ai-security-message", "MCP server registered with pending approval.", "success");
		await loadAiSecurity();
	} catch (error) {
		setNotice("ai-security-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
	}
}

async function createAiApprovalRequestFromForm(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	const targetId = String(values.get("targetId") || "").trim();
	if (!targetId) {
		setNotice("ai-approval-request-message", "Enter the target ID for this approval request.", "error");
		return;
	}
	const reason = String(values.get("reason") || "").trim();
	try {
		const payload = {
			action: values.get("action"),
			targetType: values.get("targetType"),
			targetId
		};
		if (reason) payload.reason = reason;
		await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/approvals", "POST", payload);
		form.reset();
		setNotice("ai-approval-request-message", "Human approval request recorded. No customer action was executed.", "success");
		await loadAiSecurity();
	} catch (error) {
		setNotice("ai-approval-request-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
	}
}

async function createAiPolicyFromForm(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	try {
		const payload = {
			name: values.get("name"),
			policyType: values.get("policyType"),
			enforcementMode: values.get("enforcementMode"),
			severity: values.get("severity"),
			enabled: true
		};
		const description = String(values.get("description") || "").trim();
		if (description) payload.description = description;
		await api("/api/orgs/" + encodeURIComponent(state.organizationId) + "/ai/policies", "POST", payload);
		form.reset();
		setNotice("ai-security-message", "AI policy created.", "success");
		await loadAiSecurity();
	} catch (error) {
		setNotice("ai-security-message", aiErrorText(error) + " Verify your identity in Account security when step-up is required.", "error");
	}
}

async function bootstrap() {
	byId("auth-mode").addEventListener("click", () => setAuthMode(state.mode === "login" ? "register" : "login"));
	byId("forgot-link").addEventListener("click", () => showCard("forgot-card"));
	document.querySelectorAll(".back-auth").forEach(button => button.addEventListener("click", () => showCard("auth-card")));
	byId("auth-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		const registration = state.mode === "register";
		const data = registration
			? { name: values.get("name"), email: values.get("email"), password: values.get("password"), organizationName: values.get("organizationName") }
			: { email: values.get("email"), password: values.get("password") };
	try {
			const result = await api(registration ? "/api/register" : "/api/login", "POST", data, true);
			if (registration) {
				setAuthMode("login");
				byId("auth-form").elements.email.value = String(values.get("email") || "");
				setNotice("auth-message", result.message || "Sign in to continue.", "success");
				return;
			}
			if (result.mfaRequired) {
				showCard("mfa-login-card");
				setNotice("mfa-login-message", result.message || "Enter your MFA code.");
				return;
			}
			state.user = result.user;
			state.csrf = result.csrfToken;
			state.organizationId = result.organizationId;
			showApp();
			await loadOrganizations();
			await loadAccountSecurity();
			await handleInvitation();
		} catch (error) {
			setNotice("auth-message", error.message, "error");
		}
	});
	byId("forgot-form").addEventListener("submit", async event => {
		event.preventDefault();
		const email = new FormData(event.currentTarget).get("email");
		try {
			const result = await api("/api/forgot-password", "POST", { email }, true);
			setNotice("forgot-message", result.message, "success");
		} catch (error) { setNotice("forgot-message", error.message, "error"); }
	});
	byId("reset-form").addEventListener("submit", async event => {
		event.preventDefault();
		const password = new FormData(event.currentTarget).get("password");
		try {
			const result = await api("/api/reset-password", "POST", { token: state.resetToken, password }, true);
			state.resetToken = null;
			setNotice("reset-message", result.message, "success");
		} catch (error) { setNotice("reset-message", error.message, "error"); }
	});
	byId("mfa-login-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api("/api/login/mfa", "POST", { code: values.get("code") }, true);
			state.user = result.user;
			state.csrf = result.csrfToken;
			state.organizationId = result.organizationId;
			form.reset();
			showCard("auth-card");
			showApp();
			await loadOrganizations();
			await loadAccountSecurity();
			await handleInvitation();
		} catch (error) { setNotice("mfa-login-message", error.message, "error"); }
	});
	byId("mfa-login-cancel").addEventListener("click", () => {
		setNotice("mfa-login-message", "");
		showCard("auth-card");
	});
	byId("sso-login-button").addEventListener("click", () => {
		const organizationId = byId("sso-org-id").value.trim();
		if (!organizationId) {
			setNotice("auth-message", "Enter an organization ID to start SSO sign-in.", "error");
			return;
		}
		location.href = `/api/auth/sso/start?organizationId=${encodeURIComponent(organizationId)}`;
	});
	byId("saml-login-button").addEventListener("click", () => {
		const organizationId = byId("sso-org-id").value.trim();
		if (!organizationId) {
			setNotice("auth-message", "Enter an organization ID to start SAML sign-in.", "error");
			return;
		}
		location.href = `/api/auth/saml/start?organizationId=${encodeURIComponent(organizationId)}`;
	});
	byId("step-up-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			await api("/api/account/step-up", "POST", { password: values.get("password"), code: values.get("code") });
			form.reset();
			setNotice("step-up-message", "Identity verified for 15 minutes.", "success");
			await loadAccountSecurity();
		} catch (error) { setNotice("step-up-message", error.message, "error"); }
	});
	byId("mfa-setup-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api("/api/account/mfa/setup", "POST", { password: values.get("password") });
			form.reset();
			const details = byId("mfa-setup-details");
			details.replaceChildren(
				node("h3", "", "Add this secret to your authenticator app"),
				node("pre", "", result.secret),
				node("p", "muted", result.otpauthUri)
			);
			details.hidden = false;
			byId("mfa-confirm-form").hidden = false;
			setNotice("mfa-message", "Enter a code from the authenticator app to finish setup.");
		} catch (error) { setNotice("mfa-message", error.message, "error"); }
	});
	byId("mfa-confirm-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api("/api/account/mfa/confirm", "POST", { code: values.get("code") });
			form.reset();
			await loadAccountSecurity();
			showOneTimeSecret("mfa-recovery-codes", "Recovery codes", result.recoveryCodes.join("\n"));
			setNotice("mfa-message", "MFA enabled. Store the recovery codes in a safe place.", "success");
		} catch (error) { setNotice("mfa-message", error.message, "error"); }
	});
	byId("mfa-disable-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		if (!window.confirm("Disable MFA for your account?")) return;
		try {
			await api("/api/account/mfa/disable", "POST", { password: values.get("password"), code: values.get("code") });
			form.reset();
			byId("mfa-recovery-codes").hidden = true;
			byId("mfa-setup-details").hidden = true;
			setNotice("mfa-message", "MFA disabled.", "success");
			await loadAccountSecurity();
		} catch (error) { setNotice("mfa-message", error.message, "error"); }
	});
	byId("mfa-recovery-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api("/api/account/mfa/recovery-codes", "POST", { password: values.get("password"), code: values.get("code") });
			form.reset();
			showOneTimeSecret("mfa-recovery-codes", "New recovery codes", result.recoveryCodes.join("\n"));
			setNotice("mfa-message", "Recovery codes regenerated. Old codes no longer work.", "success");
		} catch (error) { setNotice("mfa-message", error.message, "error"); }
	});
	byId("sessions-refresh").addEventListener("click", () => loadSessions());
	byId("sessions-revoke-others").addEventListener("click", async () => {
		if (!window.confirm("Sign out every other active session?")) return;
		try {
			const result = await api("/api/account/sessions", "DELETE", { confirm: true });
			setNotice("password-message", `${result.revoked} other session(s) revoked.`, "success");
			await loadSessions();
		} catch (error) { setNotice("password-message", error.message, "error"); }
	});
	byId("change-password-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			await api("/api/account/password", "POST", { currentPassword: values.get("currentPassword"), newPassword: values.get("newPassword") });
			form.reset();
			setNotice("password-message", "Password changed. Other sessions were signed out.", "success");
			await loadSessions();
		} catch (error) { setNotice("password-message", error.message, "error"); }
	});
	byId("enterprise-refresh").addEventListener("click", () => loadEnterpriseStatus());
	byId("governance-export-button").addEventListener("click", async () => {
		try {
			const data = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/data-export`);
			downloadJson(`AgentGuard-organization-${state.organizationId}.json`, data);
			setNotice("enterprise-message", "Organization data exported.", "success");
		} catch (error) { setNotice("enterprise-message", error.message, "error"); }
	});
	byId("governance-purge-button").addEventListener("click", async () => {
		if (!window.confirm("Purge expired chat, assessment, and invitation data for this organization now?")) return;
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/governance/purge`, "POST", { confirm: true });
			setNotice("enterprise-message", `Purged ${result.chat_conversations_removed} chat conversations, ${result.assessments_removed} assessments, and ${result.invitations_removed} invitations.`, "success");
			await loadEnterpriseStatus();
		} catch (error) { setNotice("enterprise-message", error.message, "error"); }
	});
	byId("api-key-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		const scopes = values.getAll("scope");
		if (!scopes.length) {
			setNotice("api-key-message", "Select at least one scope.", "error");
			return;
		}
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/api-keys`, "POST", { name: values.get("name"), scopes, expiresInDays: Number(values.get("expiresInDays")) });
			form.reset();
			showOneTimeSecret("api-key-created", "API key token", result.token);
			setNotice("api-key-message", "API key created.", "success");
			await loadApiKeys();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("api-key-message", error.message, "error"); }
	});
	byId("sso-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/sso`, "PUT", {
				providerName: values.get("providerName"),
				issuer: values.get("issuer"),
				clientId: values.get("clientId"),
				clientSecret: values.get("clientSecret"),
				scopes: values.get("scopes"),
				defaultRole: values.get("defaultRole"),
				autoProvision: values.get("autoProvision") === "on",
				enabled: values.get("enabled") === "on"
			});
			form.elements.clientSecret.value = "";
			setNotice("sso-message", "SSO settings saved.", "success");
			await loadSso();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("sso-message", error.message, "error"); }
	});
	byId("sso-disable-button").addEventListener("click", async () => {
		if (!window.confirm("Disable SSO for this organization?")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/sso`, "DELETE", { confirm: true });
			setNotice("sso-message", "SSO disabled.", "success");
			await loadSso();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("sso-message", error.message, "error"); }
	});
	byId("saml-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/saml`, "PUT", {
				providerName: values.get("providerName"),
				idpEntityId: values.get("idpEntityId"),
				ssoUrl: values.get("ssoUrl"),
				idpCertificate: values.get("idpCertificate"),
				defaultRole: values.get("defaultRole"),
				autoProvision: values.get("autoProvision") === "on",
				enabled: values.get("enabled") === "on"
			});
			form.elements.idpCertificate.value = "";
			setNotice("saml-message", "SAML settings saved.", "success");
			await loadSaml();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("saml-message", error.message, "error"); }
	});
	byId("saml-disable-button").addEventListener("click", async () => {
		if (!window.confirm("Disable SAML SSO for this organization?")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/saml`, "DELETE", { confirm: true });
			setNotice("saml-message", "SAML SSO disabled.", "success");
			await loadSaml();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("saml-message", error.message, "error"); }
	});
	byId("contract-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/contract`, "PUT", {
				contractReference: values.get("contractReference"),
				planCode: values.get("planCode"),
				status: values.get("status"),
				seatLimit: Number(values.get("seatLimit")),
				assetLimit: Number(values.get("assetLimit")),
				assessmentMonthlyLimit: Number(values.get("assessmentMonthlyLimit")),
				observationMonthlyLimit: Number(values.get("observationMonthlyLimit")),
				billingContactEmail: values.get("billingContactEmail"),
				billingNotes: values.get("billingNotes")
			});
			setNotice("contract-message", "Enterprise contract saved.", "success");
			await loadContract();
		} catch (error) { setNotice("contract-message", error.message, "error"); }
	});
	byId("contract-remove-button").addEventListener("click", async () => {
		if (!window.confirm("Remove this enterprise contract? Organization usage will return to unlimited compatibility mode.")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/contract`, "DELETE", { confirm: true });
			setNotice("contract-message", "Enterprise contract removed.", "success");
			await loadContract();
		} catch (error) { setNotice("contract-message", error.message, "error"); }
	});
	byId("scim-token-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/scim-tokens`, "POST", { name: values.get("name"), role: values.get("role") });
			form.reset();
			showOneTimeSecret("scim-token-created", "SCIM bearer token", result.value);
			setNotice("scim-message", "SCIM token created.", "success");
			await loadScimTokens();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("scim-message", error.message, "error"); }
	});
	byId("scim-groups-refresh").addEventListener("click", async () => {
		try { await loadScimGroups(); }
		catch (error) { setNotice("scim-groups-message", error.message, "error"); }
	});
	byId("siem-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		const subscribedEvents = String(values.get("subscribedEvents") || "*").split(",").map(item => item.trim()).filter(Boolean);
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/siem`, "PUT", {
				url: values.get("url"),
				secret: values.get("secret"),
				subscribedEvents,
				enabled: values.get("enabled") === "on"
			});
			form.elements.secret.value = "";
			setNotice("siem-message", "SIEM webhook saved.", "success");
			await loadSiem();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("siem-message", error.message, "error"); }
	});
	byId("siem-test-button").addEventListener("click", async () => {
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/siem/test`, "POST", {});
			setNotice("siem-message", result.delivered ? `Test event delivered (HTTP ${result.status}).` : `Test event failed: ${result.errorCode || "delivery failed"}.`, result.delivered ? "success" : "error");
			await loadSiem();
			await loadOutbox();
		} catch (error) { setNotice("siem-message", error.message, "error"); }
	});
	byId("siem-remove-button").addEventListener("click", async () => {
		if (!window.confirm("Remove the SIEM webhook from this organization?")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/siem`, "DELETE", { confirm: true });
			setNotice("siem-message", "SIEM webhook removed.", "success");
			await loadSiem();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("siem-message", error.message, "error"); }
	});
	
	byId("ai-security-refresh").addEventListener("click", () => loadAiSecurity());
	byId("ai-asset-form").addEventListener("submit", createAiAssetFromForm);
	byId("ai-mcp-form").addEventListener("submit", createAiMcpFromForm);
	byId("ai-policy-form").addEventListener("submit", createAiPolicyFromForm);
	byId("ai-approval-request-form").addEventListener("submit", createAiApprovalRequestFromForm);
	byId("monitoring-refresh").addEventListener("click", () => loadMonitoring());
	byId("monitoring-config-form").addEventListener("submit", async event => {
		event.preventDefault();
		const values = new FormData(event.currentTarget);
		const monitoringRetentionDays = Number(values.get("monitoringRetentionDays"));
		if (!Number.isInteger(monitoringRetentionDays) || monitoringRetentionDays < 1 || monitoringRetentionDays > 3650) {
			setNotice("monitoring-message", "Enter monitoring retention days from 1 to 3650.", "error");
			return;
		}
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/config`, "PATCH", { monitoringRetentionDays });
			setNotice("monitoring-message", "Monitoring retention saved.", "success");
			await loadMonitoring();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("monitoring-message", error.message, "error"); }
	});
	byId("monitoring-asset-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/monitoring/assets`, "POST", {
				name: values.get("name"),
				assetType: values.get("assetType"),
				environment: values.get("environment"),
				criticality: values.get("criticality"),
				description: values.get("description") || ""
			});
			form.reset();
			showOneTimeSecret("monitoring-asset-created", "Monitoring ingest token (POST /api/monitoring/ingest)", result.ingestToken);
			setNotice("monitoring-message", "Monitored asset registered. Copy the ingest token now.", "success");
			await loadMonitoring();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("monitoring-message", error.message, "error"); }
	});
	byId("outbox-refresh").addEventListener("click", () => loadOutbox());
	byId("outbox-process-button").addEventListener("click", async () => {
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/security/outbox/process`, "POST", {});
			setNotice("outbox-message", `Processed ${result.processed} event(s): ${result.delivered} delivered, ${result.retried} retried, ${result.deadLettered} dead-letter, ${result.skipped} skipped.`, "success");
			await loadOutbox();
			await loadEnterpriseStatus();
		} catch (error) { setNotice("outbox-message", error.message, "error"); }
	});
	byId("logout-button").addEventListener("click", async () => {
		try { await api("/api/logout", "POST", {}); } catch { /* clear local UI regardless */ }
		resetChat();
		showAuth();
	});
	byId("organization-select").addEventListener("change", async event => {
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(event.currentTarget.value)}/switch`, "POST", {});
			state.organizationId = result.organizationId;
			state.role = result.role;
			state.historyPage = 1;
			resetChat();
			await loadOrganizationData();
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("organization-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		try {
			const name = new FormData(form).get("name");
			const result = await api("/api/orgs", "POST", { name });
			state.organizationId = result.id;
			state.role = "owner";
			form.reset();
			await loadOrganizations();
			setNotice("workspace-message", "Organization created.", "success");
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("organization-settings-form").addEventListener("submit", async event => {
		event.preventDefault();
		const values = new FormData(event.currentTarget);
		const retentionDays = Number(values.get("assessmentRetentionDays"));
		if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
			setNotice("workspace-message", "Enter assessment retention days from 1 to 3650.", "error");
			return;
		}
		const chatRetentionValue = values.get("chatRetentionDays");
		const chatRetentionDays = chatRetentionValue === "" || chatRetentionValue === null ? null : Number(chatRetentionValue);
		if (chatRetentionDays !== null && (!Number.isInteger(chatRetentionDays) || chatRetentionDays < 1 || chatRetentionDays > 365)) {
			setNotice("workspace-message", "Enter chat retention days from 1 to 365, or leave it blank for the default.", "error");
			return;
		}
		const requireMfa = Boolean(event.currentTarget.elements.requireMfa.checked);
		try {
			const name = values.get("name");
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}`, "PATCH", { name, assessmentRetentionDays: retentionDays, chatRetentionDays, requireMfa });
			setNotice("workspace-message", "Organization settings saved.", "success");
			await loadOrganizations();
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("account-export-button").addEventListener("click", exportAccount);
	byId("account-delete-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		if (!window.confirm("Delete your account permanently?")) return;
		try {
			await api("/api/account", "DELETE", { password: values.get("password"), confirm: values.get("confirm") });
			form.reset();
			resetChat();
			showAuth();
			setNotice("auth-message", "Account deleted.", "success");
		} catch (error) { setNotice("account-message", error.message, "error"); }
	});
	byId("transfer-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		if (!window.confirm("Transfer organization ownership to this member?")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/transfer-ownership`, "POST", {
				userId: values.get("userId"),
				password: values.get("password"),
				confirm: values.get("confirm")
			});
			form.reset();
			setNotice("account-message", "Organization ownership transferred.", "success");
			await loadOrganizations();
		} catch (error) { setNotice("account-message", error.message, "error"); }
	});
	byId("organization-delete-form").addEventListener("submit", async event => {
		event.preventDefault();
		const form = event.currentTarget;
		const values = new FormData(form);
		if (!window.confirm("Delete this organization and its data permanently?")) return;
		try {
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}`, "DELETE", {
				confirm: values.get("confirm"),
				password: values.get("password")
			});
			form.reset();
			state.organizationId = null;
			state.role = null;
			resetChat();
			await loadOrganizations();
			setNotice("workspace-message", "Organization deleted.", "success");
		} catch (error) { setNotice("account-message", error.message, "error"); }
	});
	byId("invite-form").addEventListener("submit", invite);
	byId("assessment-button").addEventListener("click", runAssessment);
	byId("report-button").addEventListener("click", downloadReport);
	byId("assessment-export-button").addEventListener("click", downloadAssessmentExport);
	byId("history-refresh").addEventListener("click", () => loadHistory());
	byId("severity-filter").addEventListener("change", () => { state.historyPage = 1; loadHistory(); });
	byId("history-previous").addEventListener("click", () => { state.historyPage = Math.max(1, state.historyPage - 1); loadHistory(); });
	byId("history-next").addEventListener("click", () => { state.historyPage++; loadHistory(); });
	byId("audit-refresh").addEventListener("click", () => { loadAudit(); loadAuditArchives(); });
	byId("chat-audit-config-button").addEventListener("click", updateChatAuditConfig);
	byId("chat-audit-refresh").addEventListener("click", loadChatAudit);
	byId("chat-audit-export").addEventListener("click", downloadChatAuditExport);
	byId("audit-export-button").addEventListener("click", downloadAuditExport);
	byId("audit-archive-button").addEventListener("click", async () => {
		if (!window.confirm("Seal old audit events into an immutable archive? Events are not deleted.")) return;
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/audit-logs/archives`, "POST", { confirm: true });
			setNotice("audit-message", `Archived ${result.event_count} audit events.`, "success");
			await loadAuditArchives();
		} catch (error) {
			setNotice("audit-message", error.message, "error");
		}
	});
	byId("chat-new-button").addEventListener("click", () => { resetChat(); setNotice("chat-status", "Started a new conversation."); });
	byId("chat-form").addEventListener("submit", sendChat);
	byId("user-input").addEventListener("keydown", event => {
		if (event.key === "Enter" && !event.shiftKey) {
			event.preventDefault();
			byId("chat-form").requestSubmit();
		}
	});
	const initialUrl = new URL(location.href);
	const fragmentParameters = new URLSearchParams(initialUrl.hash.slice(1));
	const incomingToken = fragmentParameters.get("token");
	state.resetToken = location.pathname.includes("reset-password") ? incomingToken : null;
	state.invitationToken = location.pathname.includes("invitation") ? incomingToken : null;
	if (initialUrl.searchParams.has("token") || initialUrl.hash) {
		initialUrl.searchParams.delete("token");
		initialUrl.hash = "";
		history.replaceState(null, "", `${initialUrl.pathname}${initialUrl.search}`);
	}
	if (state.resetToken) {
		showAuth();
		showCard("reset-card");
		return;
	}
	try {
		const session = await api("/api/session", "GET", undefined, true);
		state.user = session.user;
		state.csrf = session.csrfToken;
		state.organizationId = session.organizationId;
		state.role = session.role;
		showApp();
		resetChat();
		await loadOrganizations();
		if (session.mfaEnrollmentRequired) {
			setNotice("workspace-message", "Multi-factor authentication is required for this organization. Enable MFA in Account security to continue.", "error");
		}
		await loadAccountSecurity();
		await handleInvitation();
	} catch {
		showAuth();
	}
}

bootstrap();
