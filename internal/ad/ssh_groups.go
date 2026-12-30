package ad

import (
	"strings"
	"time"
)

// Called with m.mu held. The editor may display the last set of group
// names during an outage, but never use it to create or exercise a grant.
func (m *Manager) auditDirectoryReady(now time.Time) bool {
	return m.state.Settings.Enabled && m.state.Error == "" &&
		m.state.Snapshot.membership != nil && !m.stale(now)
}

func (m *Manager) sshGroupOptions() ([]Group, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]Group{}, m.state.Snapshot.Groups...), !m.auditDirectoryReady(time.Now())
}

// A successful sync replaces the whole immutable graph. Never derive SSH
// audit membership from desktop rights or a group name supplied by the UI.
func (m *Manager) auditMember(v Visitor) (*graph, person) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.auditMemberLocked(v)
}

func (m *Manager) auditMemberLocked(v Visitor) (*graph, person) {
	now := time.Now()
	name, realm, ok := strings.Cut(v.Principal, "@")
	if v.Local || !ok || realm == "" || realm != m.state.Realm || !m.auditDirectoryReady(now) {
		return nil, person{}
	}
	g := m.state.Snapshot.membership
	u, ok := g.users[name]
	if !ok || v.Authenticated.Unix() <= 0 || !v.Authenticated.After(u.grant.Created) ||
		(v.ObjectID != "" && v.ObjectID != u.grant.ID) ||
		(!u.grant.Expires.IsZero() && !now.Before(u.grant.Expires)) {
		return nil, person{}
	}
	return g, u
}

// PortalObjectID pins a Kerberos session to a current desktop grantee or to
// an audit-only identity. The latter gets no card or right to open a terminal.
func (m *Manager) PortalObjectID(v Visitor) string {
	if _, id := m.Cards(v); id != "" {
		return id
	}
	g, u := m.auditMember(v)
	if g == nil {
		return ""
	}
	v.ObjectID = u.grant.ID
	if !m.SSHObserver(v) {
		return ""
	}
	return v.ObjectID
}

func (m *Manager) sshAuditGroups(v Visitor) map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.sshGroupsLocked(v)
}

// The terminal grants and command rules must use the same directory snapshot.
func (m *Manager) sshGroupsLocked(v Visitor) map[string]bool {
	if v.ObjectID == "" {
		return nil
	}
	g, u := m.auditMemberLocked(v)
	if g == nil {
		return nil
	}
	groups := make(map[string]bool)
	// AD omits primary group membership from memberOf. Only traverse
	// security groups present in this domain's complete LDAP response.
	queue := append([]string{g.bySID[u.primarySID]}, u.parents...)
	for len(queue) > 0 {
		id := queue[0]
		queue = queue[1:]
		if !g.isGroup[id] || groups[id] {
			continue
		}
		groups[id] = true
		queue = append(queue, g.parents[id]...)
	}
	return groups
}
