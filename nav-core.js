// مكدّس تنقّل سندك: الرجوع مباشر للرئيسية من أي شاشة، والخروج من الرئيسية بس (طلب أشرف 2026-12-28).
export function createNavStack(root) {
  const stack = [{ ...root }];
  const same = (a, b) => a.view === b.view && (a.room || "") === (b.room || "") && (a.job || "") === (b.job || "");
  return {
    current: () => stack[stack.length - 1],
    depth: () => stack.length,
    push(entry) {
      if (same(stack[stack.length - 1], entry)) return false;
      stack.push({ ...entry });
      if (stack.length > 60) stack.splice(1, stack.length - 60);
      return true;
    },
    // رجوع واحد = الرئيسية على طول مهما كان العمق؛ null = إحنا في الرئيسية والخروج مسموح.
    // بيرجع {entry, steps} وsteps عدد خطوات التاريخ اللي لازم تستهلك.
    back() {
      if (stack.length <= 1) return null;
      const steps = stack.length - 1;
      stack.length = 1;
      return { entry: stack[0], steps };
    },
    reset(entry) { stack.length = 0; stack.push({ ...entry }); },
  };
}


// الخروج من الرئيسية بدوستين: الأولى تنبّه، والتانية خلال المهلة تخرج.
export function createExitGuard(windowMs = 2000) {
  let armedAt = 0;
  return {
    press(now = Date.now()) {
      if (armedAt && now - armedAt <= windowMs) {
        armedAt = 0;
        return true;
      }
      armedAt = now;
      return false;
    },
    reset() { armedAt = 0; },
  };
}
