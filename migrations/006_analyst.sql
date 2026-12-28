SET search_path=easm,public;

-- Steps belong to the person’s decision history and survive a change of projection.
ALTER TABLE issue_decisions DROP CONSTRAINT issue_decisions_action_check,
 ADD CHECK (action IN ('accept','reopen','assign','note','close','step'));
ALTER TABLE target_records DROP CONSTRAINT target_records_kind_check,
 ADD CHECK (kind IN ('family','cloud','assets','owners','tickets','rules','feed','workspace'));
