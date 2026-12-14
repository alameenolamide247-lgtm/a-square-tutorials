ALTER TABLE questions
ADD COLUMN subject TEXT;

CREATE INDEX IF NOT EXISTS idx_questions_mock_subject_order
ON questions(mock_id, subject, sort_order);
