package rdpfile

// The two messages travel over an inherited private pipe, never over RDP.
// The controller sends Destination only after the NLA success notification.
type Admission struct {
	Certificate, Key string
	User, Code       string
}

type Destination struct {
	Address, User, Domain, CA string
	Password                  []byte
	Kerberos, Control         bool
}
