const byId = id => document.getElementById(id);
const state = { user: null, csrf: "", organizationId: null, role: null, mode: "login", historyPage: 1, chatMessages: [], resetToken: null, invitationToken: null };
const historyLimit = 20;

function node(tag, className = "", text = "") {
	const element = document.createElement(tag);
	if (className) element.className = className;
	if (text) element.textContent = text;
	return element;
}

function setNotice(id, text, kind = "") {
	const element = byId(id);
	element.textContent = text;
	element.className = `notice${kind ? ` ${kind}` : ""}`;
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
	for (const id of ["auth-card", "forgot-card", "reset-card"]) byId(id).hidden = id !== cardId;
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
	byId("invite-form").hidden = !canManage;
	byId("invite-form").elements.role.querySelector('option[value="admin"]').disabled = state.role === "admin";
	byId("members-section").hidden = !canManage;
	byId("organization-settings-form").hidden = !canManage;
	byId("audit-refresh").hidden = !["owner", "admin"].includes(state.role);
	byId("audit-section").hidden = !["owner", "admin"].includes(state.role);
	byId("assessment-section").hidden = state.role === "viewer";
	byId("chat-section").hidden = state.role === "viewer";
	byId("audit-list").replaceChildren();
	const loads = [loadHistory(), loadOrganizationSettings()];
	if (canManage) loads.push(loadMembers(), loadAudit());
	await Promise.allSettled(loads);
}

async function loadOrganizationSettings() {
	if (!["owner", "admin"].includes(state.role)) return;
	try {
		const organization = await api(`/api/orgs/${encodeURIComponent(state.organizationId)}`);
		byId("organization-settings-form").elements.name.value = organization.name;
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
			const open = node("button", "secondary", "View findings");
			open.type = "button";
			open.addEventListener("click", () => showAssessment(assessment.id));
			card.append(title, date, open);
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
					try {
						await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/members/${encodeURIComponent(member.user_id)}`, "DELETE", {});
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
			const metadata = node("pre", "muted", JSON.stringify(JSON.parse(entry.metadata_json), null, 2));
			card.append(metadata);
			target.append(card);
		}
	} catch (error) {
		target.replaceChildren(node("p", "notice error", error.message));
	}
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
		const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
		const objectUrl = URL.createObjectURL(blob);
		const link = document.createElement("a");
		link.href = objectUrl;
		link.download = `AgentGuard-report-${id}.json`;
		link.click();
		setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
	} catch (error) {
		setNotice("assessment-message", error.message, "error");
	}
}

async function invite(event) {
	event.preventDefault();
	const form = event.currentTarget;
	const values = new FormData(form);
	try {
		await api(`/api/orgs/${encodeURIComponent(state.organizationId)}/invitations`, "POST", { email: values.get("email"), role: values.get("role") });
		form.reset();
		setNotice("member-message", "Invitation sent by email.", "success");
		await loadMembers();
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
	let assistantNode = node("div", "message assistant");
	byId("chat-messages").append(assistantNode);
	try {
		const response = await fetch(`/api/orgs/${encodeURIComponent(state.organizationId)}/chat`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
			credentials: "same-origin",
			body: JSON.stringify({ messages: state.chatMessages.slice(-30) })
		});
		if (!response.ok) {
			let error = "AI service is temporarily unavailable.";
			try { error = (await response.json()).error || error; } catch { /* safe generic error */ }
			throw new Error(error);
		}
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
			state.user = result.user;
			state.csrf = result.csrfToken;
			state.organizationId = result.organizationId;
			showApp();
			await loadOrganizations();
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
	byId("logout-button").addEventListener("click", async () => {
		try { await api("/api/logout", "POST", {}); } catch { /* clear local UI regardless */ }
		state.chatMessages = [];
		byId("chat-messages").replaceChildren();
		showAuth();
	});
	byId("organization-select").addEventListener("change", async event => {
		try {
			const result = await api(`/api/orgs/${encodeURIComponent(event.currentTarget.value)}/switch`, "POST", {});
			state.organizationId = result.organizationId;
			state.role = result.role;
			state.historyPage = 1;
			state.chatMessages = [];
			byId("chat-messages").replaceChildren();
			await loadOrganizationData();
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("organization-form").addEventListener("submit", async event => {
		event.preventDefault();
		try {
			const name = new FormData(event.currentTarget).get("name");
			const result = await api("/api/orgs", "POST", { name });
			state.organizationId = result.id;
			state.role = "owner";
			event.currentTarget.reset();
			await loadOrganizations();
			setNotice("workspace-message", "Organization created.", "success");
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("organization-settings-form").addEventListener("submit", async event => {
		event.preventDefault();
		try {
			const name = new FormData(event.currentTarget).get("name");
			await api(`/api/orgs/${encodeURIComponent(state.organizationId)}`, "PATCH", { name });
			setNotice("workspace-message", "Organization settings saved.", "success");
			await loadOrganizations();
		} catch (error) { setNotice("workspace-message", error.message, "error"); }
	});
	byId("invite-form").addEventListener("submit", invite);
	byId("assessment-button").addEventListener("click", runAssessment);
	byId("report-button").addEventListener("click", downloadReport);
	byId("history-refresh").addEventListener("click", () => loadHistory());
	byId("severity-filter").addEventListener("change", () => { state.historyPage = 1; loadHistory(); });
	byId("history-previous").addEventListener("click", () => { state.historyPage = Math.max(1, state.historyPage - 1); loadHistory(); });
	byId("history-next").addEventListener("click", () => { state.historyPage++; loadHistory(); });
	byId("audit-refresh").addEventListener("click", loadAudit);
	byId("chat-form").addEventListener("submit", sendChat);
	byId("user-input").addEventListener("keydown", event => {
		if (event.key === "Enter" && !event.shiftKey) {
			event.preventDefault();
			byId("chat-form").requestSubmit();
		}
	});
	const initialUrl = new URL(location.href);
	const fragmentParameters = new URLSearchParams(initialUrl.hash.slice(1));
	const incomingToken = fragmentParameters.get("token") || initialUrl.searchParams.get("token");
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
		byId("chat-messages").append(node("div", "message assistant", "Hello. Ask me about defensive AI-agent security practices."));
		await loadOrganizations();
		await handleInvitation();
	} catch {
		showAuth();
	}
}

bootstrap();
