package validation

type IngestMetadata struct {
	ExternalID string `validate:"required,min=1,max=512"`
	EnvID      string `validate:"omitempty,uuid_or_empty"`
	ClientIP   string `validate:"omitempty,ip_or_empty"`
	SessionID  string `validate:"omitempty,min=1,max=256"`
	UserAgent  string `validate:"omitempty,max=1024"`
	Timestamp  string `validate:"omitempty,rfc3339"`
}