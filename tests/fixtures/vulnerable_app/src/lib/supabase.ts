import { createClient } from '@supabase/supabase-js'

const supabaseUrl = 'https://abc123.supabase.co'
const supabaseAnonKey = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.public-key-here'
const supabaseServiceRoleKey = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.service-role-secret-key'

export const supabase = createClient(supabaseUrl, supabaseServiceRoleKey)
