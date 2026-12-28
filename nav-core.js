// مكدّس تنقّل الغرفة: الرجوع شاشة شاشة، والخروج من الرئيسية بس.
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
    // true = اتعاملنا مع الرجوع جوه البرنامج؛ false = إحنا في الرئيسية
    back() {
      if (stack.length <= 1) return null;
      stack.pop();
      return stack[stack.length - 1];
    },
    reset(entry) { stack.length = 0; stack.push({ ...entry }); },
  };
}
